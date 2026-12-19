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
//!
//! Each offer carries a number. The numbers of one Service only go up.
//! An end takes the values of a peer only from an offer with a number
//! higher than the highest number that it took from that peer, and only
//! while the Session of the stream is open. An answer with an offer tells
//! that the Target holds the offer of the opener. So only the opener sets
//! its mark, when such an answer arrives.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lptr_identity::DeviceId;
use lptr_proto::{PATH_NETWORK_TAILCAT, PathMsg, decode_path_msg, encode_path_msg};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::number::PathNumbers;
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
    /// The tunnel address of the node of the peer, from its saved token.
    ///
    /// A token that the library does not read gives `None`.
    pub fn tunnel_address(&self) -> Option<String> {
        library::address(&self.peer_token)
    }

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

    /// Whether the file holds the values of the peer: the token `token`
    /// and the client key `client_key`.
    fn holds(&self, token: &str, client_key: &str) -> bool {
        *self.peer_token == token && self.peer_client_key == client_key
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
/// 0600, and its folder mode 0700. The compare takes each permission bit,
/// also the bits of the user, the group, and the sticky flag. A host
/// without file modes answers true.
fn private_modes(dir: &Path, peer: &DeviceId) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| {
            std::fs::metadata(path)
                .ok()
                .map(|meta| meta.permissions().mode() & 0o7777)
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

    /// The tunnel address of the node of a token.
    #[cfg(feature = "net-tailcat")]
    pub(super) fn address(token: &str) -> Option<String> {
        lptr_transport::tailcat::token_address(token).ok()
    }

    /// A build without the Tailcat type reads no token.
    #[cfg(not(feature = "net-tailcat"))]
    pub(super) fn address(_token: &str) -> Option<String> {
        None
    }
}

/// The tunnel address of the node of `peer`, from the saved token of the
/// peer in the profile folder `dir`.
///
/// No peer file, or a token that the library does not read, gives
/// `None`. A dial of the address goes to the node of the peer.
pub fn peer_address(dir: &Path, peer: &DeviceId) -> Option<String> {
    load_peer(dir, peer)?.tunnel_address()
}

// ---------------------------------------------------------------------------
// The exchange
// ---------------------------------------------------------------------------

/// The life of the node of one profile.
///
/// A compose, a save, and the call of the peer list hold the life while
/// they run. The end of the profile waits for such a step. A later step
/// finds the life ended and does nothing. So no step writes below the
/// folder of a profile after its end. No message of an old node takes a
/// number after the end of its life.
#[derive(Debug)]
pub(crate) struct ProfileLife(Mutex<bool>);

impl ProfileLife {
    /// The life of a node that runs.
    #[cfg(feature = "net-tailcat")]
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(true)))
    }

    /// Keep the profile alive for one step. `None` means that the
    /// profile ended.
    fn hold(&self) -> Option<std::sync::MutexGuard<'_, bool>> {
        let live = self.0.lock().ok()?;
        (*live).then_some(live)
    }

    /// End the profile. The call waits for a step that holds the life.
    #[cfg(feature = "net-tailcat")]
    pub(crate) fn end(&self) {
        if let Ok(mut live) = self.0.lock() {
            *live = false;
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
    /// In a step of the follow task of the trust store. The stop comes
    /// after the check of the node of the task. It comes before the read
    /// of the slot and of the saved peers.
    FollowRead,
    /// In a step of the follow task of the trust store, after the waits
    /// of its plan, before the apply.
    FollowApply,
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

/// The read of the connection token of the own tunnel server. `None`
/// means that the node is gone. The token is a secret.
pub(crate) type TokenRead = Arc<dyn Fn() -> Option<Zeroizing<String>> + Send + Sync>;

/// The own side of one exchange: a Tailcat profile with a running node.
pub(crate) struct OwnSide {
    /// The read of the connection token of the own tunnel server. The
    /// compose step reads the token under the life of the profile.
    pub(crate) token: TokenRead,
    /// The relay servers that the profile takes in an offer.
    pub(crate) source: RelaySource,
    /// The state folder of the profile.
    pub(crate) dir: PathBuf,
    /// The life of the node of the profile. A compose and a save need it.
    pub(crate) life: Arc<ProfileLife>,
}

impl OwnSide {
    /// The connection token of the own tunnel server now. It is a
    /// secret.
    pub(crate) fn token(&self) -> Option<Zeroizing<String>> {
        (self.token)()
    }
}

/// The Session of one path stream.
///
/// The value holds a weak sender of the commands of the Session. The
/// task of the Session closes its command queue at its end. The sender
/// then reads as closed. A Session with no sender left reads as closed
/// too.
#[derive(Clone, Default)]
pub(crate) struct StreamSession(Option<tokio::sync::mpsc::WeakSender<crate::SessionCmd>>);

impl StreamSession {
    /// The Session of the command sender `sender`.
    pub(crate) fn of(sender: &tokio::sync::mpsc::Sender<crate::SessionCmd>) -> Self {
        Self(Some(sender.downgrade()))
    }

    /// The Session of the weak command sender `sender`. No sender gives
    /// a closed Session.
    pub(crate) fn of_weak(
        sender: Option<tokio::sync::mpsc::WeakSender<crate::SessionCmd>>,
    ) -> Self {
        Self(sender)
    }

    /// Whether the Session is still open.
    fn is_open(&self) -> bool {
        self.0
            .as_ref()
            .and_then(tokio::sync::mpsc::WeakSender::upgrade)
            .is_some_and(|sender| !sender.is_closed())
    }
}

/// How one exchange ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExchangeEnd {
    /// The exchange wrote the peer file. The file holds the values of the
    /// offer of the peer.
    Saved,
    /// The peer file already held the values of the offer of the peer.
    /// The exchange wrote no value, and the node keeps its peer list.
    Kept,
    /// The number of the offer was not higher than the highest number of
    /// the peer. The peer file holds other values, or there is no file.
    /// The exchange took no value.
    Stale,
    /// The Session of the stream closed before the save. The exchange
    /// took no value.
    Closed,
    /// The exchange saved nothing, and nothing is wrong. The far end has
    /// no such network, or it does not know the stream.
    Nothing,
    /// The far end broke the order of the stream. The exchange saved
    /// nothing.
    Broken,
    /// The offer of the peer failed a check. The exchange saved nothing.
    Refused(OfferFault),
    /// The peer file could not be written, or the profile ended.
    WriteFailed,
}

/// One offer of a peer that an exchange takes.
struct Offer<'a> {
    /// The connection token of the peer. It is a secret.
    token: &'a Zeroizing<String>,
    /// The public key of the tunnel client of the peer.
    client_key: &'a [u8; lptr_proto::PATH_CLIENT_KEY_BYTES],
    /// The number of the message of the peer.
    number: u64,
}

/// The cause of one peer, and the block of its saved offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PeerCause {
    /// The cause of the last failed check of an offer of the peer.
    cause: &'static str,
    /// Whether the saved offer of the peer fails check two against the
    /// own relay source. Such an offer is blocked.
    blocked: bool,
}

/// Whether the saved offer `file` fails check two against the own relay
/// source `source`. Each event that blocks a saved offer uses this check.
fn fails_relay_check(file: &PeerFile, source: &RelaySource) -> bool {
    check_offer(&file.peer_token, source) == Err(OfferFault::RelayDiffers)
}

/// Write the line of the block of the saved offer of `peer`. The line
/// names no token and no key.
fn log_block(peer: &DeviceId) {
    tracing::debug!(
        "the saved path offer of {} is blocked: {}",
        peer.short(),
        CAUSE_RELAY_DIFFERS
    );
}

/// The own client keys and the records of the peers.
#[derive(Default)]
struct PeerBook {
    /// The own client key of each peer, by the folder of the profile and
    /// the peer. A key enters at its first read or its making, while the
    /// life of its profile holds. It stays until the end of that life.
    own_keys: HashMap<(PathBuf, DeviceId), Zeroizing<String>>,
    /// The highest number that the Service took from each peer. The
    /// record outlives each life of a profile. A restart of the Service
    /// clears it.
    records: HashMap<DeviceId, u64>,
}

/// The offer state of the Service.
///
/// The state holds the own client key and the cause of each peer. It
/// also holds the highest number of each peer and the source of the own
/// numbers.
///
/// The path exchange takes its locks in this order. The life of a
/// profile comes first, then the book, then the number source, then
/// `causes`. The node slot and the map of open exchanges of
/// [`TailcatPaths`] are short locks. No step takes another lock while it holds one of them. No step
/// holds one of them while it waits for the life of a profile.
pub struct PathOffers {
    /// The own client keys and the records of the peers.
    ///
    /// One lock covers each step that reads or writes a peer file. The
    /// steps are the compose of a message and the save of an offer. So
    /// two exchanges with one peer send one client key. The check of a
    /// number, its record, and the write of the file are one step.
    book: Mutex<PeerBook>,
    /// The cause of each peer whose last offer failed a check, and the
    /// block of its saved offer. A cause enters the map only while the
    /// life of its profile holds. The end of the profile clears the map:
    /// one profile runs a node at one time.
    causes: Mutex<HashMap<DeviceId, PeerCause>>,
    /// The source of the numbers of the own messages.
    numbers: PathNumbers,
    /// The armed stops of the exchange (test hook).
    #[cfg(any(test, feature = "test-util"))]
    holds: PathHolds,
}

impl std::fmt::Debug for PathOffers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PathOffers").finish_non_exhaustive()
    }
}

impl PathOffers {
    /// An offer state with no peer and the number source `numbers`.
    pub fn new(numbers: PathNumbers) -> Self {
        Self {
            book: Mutex::new(PeerBook::default()),
            causes: Mutex::new(HashMap::new()),
            numbers,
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
            .and_then(|causes| causes.get(peer).map(|state| state.cause))
    }

    /// Each peer with a recorded cause, and the cause.
    ///
    /// The call reads the record as it stands, and it changes nothing.
    /// The list has no order.
    pub fn causes(&self) -> Vec<(DeviceId, &'static str)> {
        self.causes
            .lock()
            .map(|causes| {
                causes
                    .iter()
                    .map(|(peer, state)| (peer.clone(), state.cause))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether the saved offer of `peer` is blocked.
    ///
    /// A saved offer that fails check two against the own relay source is
    /// blocked. Two events check it. The first is a refusal by check two
    /// of an offer of that Point. The second is the start of a node. A blocked Point shows the cause
    /// `relay_differs`. Its saved offer gives no dial, no candidate, and no
    /// entry of the node. The saved offer and the peer file stay. A later
    /// offer that the exchange takes ends the block.
    pub fn blocked(&self, peer: &DeviceId) -> bool {
        self.causes
            .lock()
            .ok()
            .and_then(|causes| causes.get(peer).map(|state| state.blocked))
            .unwrap_or(false)
    }

    /// Block the saved offer of `peer` (test hook).
    #[cfg(all(test, feature = "net-tailcat"))]
    pub(crate) fn block_for_test(&self, peer: &DeviceId) {
        if let Ok(mut causes) = self.causes.lock() {
            causes.insert(
                peer.clone(),
                PeerCause {
                    cause: CAUSE_RELAY_DIFFERS,
                    blocked: true,
                },
            );
        }
    }

    /// Record the cause `relay_differs` of `peer` after check two refused
    /// an offer of that Point.
    ///
    /// The refusal checks the saved offer of `peer` against the own relay
    /// source of `own`, with the check of [`Self::block_differing`]. A
    /// saved offer that fails it is blocked. A saved offer that passes it
    /// stays usable. The caller holds the life of the profile, so no save
    /// runs beside the check.
    fn record_relay_differs(&self, own: &OwnSide, peer: &DeviceId) {
        let blocked =
            load_peer(&own.dir, peer).is_some_and(|file| fails_relay_check(&file, &own.source));
        let Ok(mut causes) = self.causes.lock() else {
            return;
        };
        if blocked {
            log_block(peer);
        }
        causes.insert(
            peer.clone(),
            PeerCause {
                cause: CAUSE_RELAY_DIFFERS,
                blocked,
            },
        );
    }

    /// Check each saved offer of the profile folder `dir` against the own
    /// relay source `source`. Block each offer that fails check two.
    ///
    /// The node of the profile starts with `source`, so the call runs at
    /// each start of a node. A new relay source thus checks each saved
    /// offer again. The call holds `life`. So no save of the same life
    /// runs beside the check. A life that ended blocks nothing.
    #[cfg(feature = "net-tailcat")]
    fn block_differing(&self, dir: &Path, source: &RelaySource, life: &ProfileLife) {
        let Some(_life) = life.hold() else {
            return;
        };
        let differing: Vec<DeviceId> = saved_peers(dir)
            .into_iter()
            .filter(|(_, file)| fails_relay_check(file, source))
            .map(|(id, _)| id)
            .collect();
        let Ok(mut causes) = self.causes.lock() else {
            return;
        };
        for id in differing {
            log_block(&id);
            causes.insert(
                id,
                PeerCause {
                    cause: CAUSE_RELAY_DIFFERS,
                    blocked: true,
                },
            );
        }
    }

    /// Forget the state of each peer outside `kept`.
    ///
    /// The trust store changed: a removed Point keeps no client key and
    /// no cause here.
    pub fn retain_peers(&self, kept: &dyn Fn(&DeviceId) -> bool) {
        if let Ok(mut book) = self.book.lock() {
            book.own_keys.retain(|(_, peer), _| kept(peer));
        }
        if let Ok(mut causes) = self.causes.lock() {
            causes.retain(|peer, _| kept(peer));
        }
    }

    /// Forget the client keys and the causes of the profile with the
    /// folder `dir`. The life of the profile ended before the call. The
    /// records of the peers stay.
    #[cfg(feature = "net-tailcat")]
    pub(crate) fn forget_profile(&self, dir: &Path) {
        if let Ok(mut book) = self.book.lock() {
            book.own_keys.retain(|(folder, _), _| folder != dir);
        }
        if let Ok(mut causes) = self.causes.lock() {
            causes.clear();
        }
    }

    /// The private client key that the own side keeps for `peer`.
    ///
    /// The caller holds the life of the profile and the lock of the book.
    /// The key in the memory comes first, then the key of the peer file.
    /// Else the call makes a new key. The memory keeps the key until the
    /// life of the profile ends. So a deleted or damaged peer file selects
    /// no other key during that life.
    fn own_key(
        &self,
        book: &mut PeerBook,
        own: &OwnSide,
        peer: &DeviceId,
    ) -> Option<Zeroizing<String>> {
        let slot = (own.dir.clone(), peer.clone());
        if let Some(key) = book.own_keys.get(&slot) {
            return Some(key.clone());
        }
        let key = match load_peer(&own.dir, peer) {
            Some(file) => file.own_client_key,
            None => {
                #[cfg(any(test, feature = "test-util"))]
                self.holds.wait_at(PathStop::KeyLookup);
                library::new_client_key()?
            }
        };
        book.own_keys.insert(slot, key.clone());
        Some(key)
    }

    /// Whether the peer confirmed the current own offer.
    pub(crate) fn confirmed(&self, own: &OwnSide, peer: &DeviceId) -> bool {
        let Some(file) = load_peer(&own.dir, peer) else {
            return false;
        };
        let (Some(public), Some(token)) = (library::public_key(&file.own_client_key), own.token())
        else {
            return false;
        };
        file.confirmed_offer.as_deref() == Some(offer_mark(&token, &public).as_str())
    }

    /// The linked Points of `linked` that get one dial for the own offer.
    ///
    /// A Point in `open` has an open linked Session. It gets its exchange
    /// on that Session, so it gets no dial. A Point that confirmed the
    /// current own offer gets no dial either. A Point with no peer file,
    /// with no mark, or with the mark of another offer gets one dial.
    #[cfg(feature = "net-tailcat")]
    pub(crate) fn dial_points(
        &self,
        own: &OwnSide,
        linked: impl IntoIterator<Item = DeviceId>,
        open: &[DeviceId],
    ) -> Vec<DeviceId> {
        linked
            .into_iter()
            .filter(|peer| !open.contains(peer) && !self.confirmed(own, peer))
            .collect()
    }

    /// Compose one own offer for `peer`, with its mark.
    ///
    /// The step holds the life of the profile. It reads the token, selects
    /// the own client key, and takes the number. A life that ended
    /// composes no message and reads no key. A stopped number source
    /// composes no message either.
    fn compose(&self, own: &OwnSide, peer: &DeviceId) -> Option<(PathMsg, String)> {
        let _life = own.life.hold()?;
        let token = own.token()?;
        let mut book = self.book.lock().ok()?;
        let key = self.own_key(&mut book, own, peer)?;
        let public = library::public_key(&key)?;
        let client_key = client_key_bytes(&public)?;
        let mark = offer_mark(&token, &public);
        let number = self.numbers.take()?;
        let msg = PathMsg::Offer {
            network: PATH_NETWORK_TAILCAT.to_string(),
            token,
            client_key,
            number,
        };
        Some((msg, mark))
    }

    /// Run the exchange as the end that opened the stream.
    ///
    /// The opener composes its offer after the open of the stream and
    /// sends it at once. It reads one answer and closes the stream. The
    /// close ends the stream at both ends. The opener then reads each
    /// message that the far end sent before the close. A second message
    /// breaks the order of the stream: the opener saves nothing and sets
    /// no mark. Three events end the stream. They are the end of the
    /// queue, the end of the Session, and the end of the wait bound.
    ///
    /// An answer with an offer tells that the Target holds the sent offer.
    /// The opener then takes the values of the answer by the rules of the
    /// save. It also sets the mark of the sent offer. A far end that
    /// answers `path_none` or closes the stream with no answer leaves
    /// nothing saved and no mark.
    pub(crate) async fn open<S: PathStream>(
        &self,
        stream: &mut S,
        own: &OwnSide,
        peer: &DeviceId,
        session: &StreamSession,
    ) -> ExchangeEnd {
        let Some((offer, mark)) = self.compose(own, peer) else {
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
                number,
            }) if network == PATH_NETWORK_TAILCAT => {
                let offer = Offer {
                    token: &token,
                    client_key: &client_key,
                    number,
                };
                self.take_offer(own, peer, offer, Some(&mark), session)
                    .await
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
    /// The Target reads one message and answers with one message. It
    /// saves a valid offer of the peer first, by the rules of the save.
    /// Its peer file can then hold the values of the offer. Only then, and
    /// only with a live life, does it answer with its own offer. It
    /// composes that answer after the save. Each other offer of the
    /// network gets `path_none`. The cases are a number that is not higher
    /// with other values, a closed Session, and a failed check. A failed save sends no answer
    /// and closes the stream. A Target sets no mark. The answer is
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
        session: &StreamSession,
    ) -> ExchangeEnd {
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
                    number,
                },
                Some(own),
            ) if network == PATH_NETWORK_TAILCAT => {
                let offer = Offer {
                    token: &token,
                    client_key: &client_key,
                    number,
                };
                let end = self.take_offer(own, peer, offer, None, session).await;
                match end {
                    ExchangeEnd::WriteFailed => {
                        stream.close().await;
                        return end;
                    }
                    ExchangeEnd::Saved | ExchangeEnd::Kept => match self.compose(own, peer) {
                        Some((offer, _)) => (offer, end),
                        None => (PathMsg::None { network }, end),
                    },
                    _ => (PathMsg::None { network }, end),
                }
            }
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

    /// Check one offer of `peer`, and take its values by the order of the
    /// numbers.
    ///
    /// A failed check takes nothing, and it writes one line with the
    /// cause and no token. Check two sets the cause `relay_differs` for
    /// the peer. It blocks the saved offer of the peer when that offer
    /// fails check two too. A taken offer clears the cause and the block.
    /// An offer with a number that is not higher takes nothing, so it
    /// clears no cause.
    ///
    /// `mark` is the mark of the own offer of an opener. The opener sets it
    /// in its peer file, also when it takes no value of the answer. A
    /// Target gives no mark: its save keeps the mark of the file.
    async fn take_offer(
        &self,
        own: &OwnSide,
        peer: &DeviceId,
        offer: Offer<'_>,
        mark: Option<&str>,
        session: &StreamSession,
    ) -> ExchangeEnd {
        let checked = check_offer(offer.token, &own.source);
        match checked {
            Err(fault) => {
                tracing::debug!(
                    "the path offer of {} is not saved: {}",
                    peer.short(),
                    fault.cause()
                );
                if fault == OfferFault::RelayDiffers
                    && let Some(_life) = own.life.hold()
                {
                    self.record_relay_differs(own, peer);
                }
                if mark.is_none() {
                    return ExchangeEnd::Refused(fault);
                }
            }
            Ok(()) => {
                #[cfg(any(test, feature = "test-util"))]
                self.holds.wait_in_task_at(PathStop::Save).await;
            }
        }
        // The profile stays alive while the save runs. A profile that
        // ended takes no file and sets no mark.
        let Some(_life) = own.life.hold() else {
            tracing::debug!(
                "the path offer of {} is not saved: the profile ended",
                peer.short()
            );
            return ExchangeEnd::WriteFailed;
        };
        let end = match self.book.lock() {
            Ok(mut book) => self.save(&mut book, own, peer, &offer, checked, mark, session),
            Err(_) => ExchangeEnd::WriteFailed,
        };
        if end == ExchangeEnd::Saved
            && let Ok(mut causes) = self.causes.lock()
        {
            causes.remove(peer);
        }
        end
    }

    /// The save of one offer. The caller holds the life of the profile
    /// and the lock of the book. So the checks, the write, and the record
    /// are one step.
    ///
    /// The save takes the values of the offer on three conditions. The
    /// check passed, the Session is open, and the number is higher than
    /// the record. Equal values move the record. Three events then write
    /// the file: a new mark, a repair of its modes, and a blocked Point.
    /// So the end of a block is a save, and the node gets the list
    /// again. An opener sets its mark in the file in each case, when a
    /// file exists.
    #[allow(clippy::too_many_arguments)]
    fn save(
        &self,
        book: &mut PeerBook,
        own: &OwnSide,
        peer: &DeviceId,
        offer: &Offer<'_>,
        checked: Result<(), OfferFault>,
        mark: Option<&str>,
        session: &StreamSession,
    ) -> ExchangeEnd {
        let old = load_peer(&own.dir, peer);
        let client_key = client_key_text(offer.client_key);
        let holds = old
            .as_ref()
            .is_some_and(|file| file.holds(offer.token, &client_key));
        let higher = book
            .records
            .get(peer)
            .is_none_or(|record| offer.number > *record);
        let end = match checked {
            Err(fault) => ExchangeEnd::Refused(fault),
            Ok(()) if !session.is_open() => ExchangeEnd::Closed,
            Ok(()) if !higher && holds => ExchangeEnd::Kept,
            Ok(()) if !higher => ExchangeEnd::Stale,
            Ok(()) => {
                let Some(own_key) = self.own_key(book, own, peer) else {
                    return ExchangeEnd::WriteFailed;
                };
                let confirmed = match mark {
                    Some(mark) => Some(mark.to_string()),
                    None => old.as_ref().and_then(|file| file.confirmed_offer.clone()),
                };
                let write = !holds
                    || old.as_ref().and_then(|file| file.confirmed_offer.as_ref())
                        != confirmed.as_ref()
                    || !private_modes(&own.dir, peer)
                    || self.blocked(peer);
                if write {
                    let file = PeerFile {
                        v: PEER_VERSION,
                        peer_token: offer.token.clone(),
                        peer_client_key: client_key,
                        own_client_key: own_key,
                        confirmed_offer: confirmed,
                    };
                    if let Err(e) = write_peer(&own.dir, peer, &file) {
                        return write_failed(peer, &e);
                    }
                }
                book.records.insert(peer.clone(), offer.number);
                return if write {
                    ExchangeEnd::Saved
                } else {
                    ExchangeEnd::Kept
                };
            }
        };
        if end == ExchangeEnd::Closed {
            tracing::debug!(
                "the path offer of {} is not saved: the Session closed",
                peer.short()
            );
        } else if end == ExchangeEnd::Stale {
            tracing::debug!(
                "the path offer of {} is not saved: the number is not higher",
                peer.short()
            );
        }
        // No value is taken. An opener sets its mark in the file that
        // exists, and the write keeps each other field.
        if let (Some(mark), Some(mut file)) = (mark, old)
            && file.confirmed_offer.as_deref() != Some(mark)
        {
            file.confirmed_offer = Some(mark.to_string());
            if let Err(e) = write_peer(&own.dir, peer, &file) {
                return write_failed(peer, &e);
            }
        }
        end
    }
}

/// The end of a save whose write failed. The line names the kind of the
/// error and no value of the file.
fn write_failed(peer: &DeviceId, error: &std::io::Error) -> ExchangeEnd {
    tracing::debug!(
        "the path offer of {} is not saved: the peer file: {}",
        peer.short(),
        error.kind()
    );
    ExchangeEnd::WriteFailed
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
    /// The last peer list that the node took. `None` before the first
    /// list, and after a list that the node refused.
    sent: Arc<Mutex<Option<Vec<SentPeer>>>>,
}

/// One entry of a peer list of the node, with the Point of the entry.
///
/// The type has no `Debug` form: it holds a token and a client key.
#[cfg(feature = "net-tailcat")]
#[derive(PartialEq, Eq)]
struct SentPeer {
    /// The Point of the entry.
    id: DeviceId,
    /// The name of the Point.
    name: String,
    /// The token of the tunnel server of the Point.
    token: Zeroizing<String>,
    /// The public key of the tunnel client of the Point.
    client_key: String,
    /// The private key of the own tunnel client for the Point.
    own_client_key: Zeroizing<String>,
}

/// The bound of the wait for the Sessions of a Point whose key leaves
/// the peer list.
#[cfg(feature = "net-tailcat")]
pub(crate) const DROP_SESSION_WAIT: Duration = Duration::from_secs(5);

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
    /// The submitted peer lists. See [`Self::submit_peers`].
    #[cfg(feature = "net-tailcat")]
    submissions: Submissions,
}

/// The submitted peer lists of a Service, and the steps of the follow
/// task that covered them.
#[cfg(feature = "net-tailcat")]
struct Submissions {
    /// Wakes the follow task for a submitted list.
    wake: tokio::sync::Notify,
    /// The count of the submitted lists.
    asked: std::sync::atomic::AtomicU64,
    /// The count of the submitted lists that a step of the follow task
    /// covered.
    covered: tokio::sync::watch::Sender<u64>,
    /// The count of the running follow tasks.
    followers: std::sync::atomic::AtomicUsize,
}

/// Counts one running follow task in [`Submissions::followers`].
#[cfg(feature = "net-tailcat")]
struct Follower<'a>(&'a Submissions);

#[cfg(feature = "net-tailcat")]
impl<'a> Follower<'a> {
    /// Count a new follow task.
    fn new(submissions: &'a Submissions) -> Self {
        submissions
            .followers
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self(submissions)
    }
}

#[cfg(feature = "net-tailcat")]
impl Drop for Follower<'_> {
    fn drop(&mut self) {
        self.0
            .followers
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The bound of the wait of one submitter for the step that covers its
/// list. Two waits for the Sessions of dropped Points fit in it.
#[cfg(feature = "net-tailcat")]
const SUBMIT_WAIT: Duration = Duration::from_secs(15);

/// The peer list of one step, from one read of the saved peers and of the
/// trust store.
#[cfg(feature = "net-tailcat")]
struct PeerPlan {
    /// The stack of the node.
    stack: Arc<dyn lptr_transport::stack::NetworkStack>,
    /// The state folder of the profile.
    dir: PathBuf,
    /// The life of the node.
    life: Arc<ProfileLife>,
    /// The last list that the node took.
    sent: Arc<Mutex<Option<Vec<SentPeer>>>>,
    /// The Points with a trust record.
    trusted: std::collections::HashSet<DeviceId>,
    /// The saved Points with no trust record.
    untrusted: Vec<DeviceId>,
    /// The list for the node.
    list: Vec<SentPeer>,
}

/// The Session senders of the Service, by peer.
pub(crate) type SessionSenders =
    Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<crate::SessionCmd>>>>;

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
    /// The path exchange of a Service with its trust store and its data
    /// folder `data_dir`. The data folder holds the start value of the
    /// numbers of the own messages.
    ///
    /// A build without the Tailcat type has no node and takes no trust
    /// store.
    pub fn new(
        #[cfg(feature = "net-tailcat")] trust_store: Arc<Mutex<lptr_trust::store::TrustStore>>,
        data_dir: &Path,
    ) -> Self {
        Self {
            offers: PathOffers::new(PathNumbers::new(data_dir)),
            #[cfg(feature = "net-tailcat")]
            node: Mutex::new(None),
            #[cfg(feature = "net-tailcat")]
            trust_store,
            opening: Mutex::new(HashMap::new()),
            #[cfg(feature = "net-tailcat")]
            submissions: Submissions {
                wake: tokio::sync::Notify::new(),
                asked: std::sync::atomic::AtomicU64::new(0),
                covered: tokio::sync::watch::Sender::new(0),
                followers: std::sync::atomic::AtomicUsize::new(0),
            },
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
    /// The call calls no function of the node beyond the read of its relay
    /// list. The Service calls it together with the install of the stack.
    /// So a later end of the profile finds the slot. The caller then gives
    /// the saved peer entries to the node ([`Self::apply_peers`]). It also
    /// opens an exchange with each linked Point that has an open Session.
    ///
    /// The call ends the life of an old node first. It clears the client
    /// keys and the causes of that life. Only then does the new node enter
    /// the slot. The call then blocks each saved offer that fails check
    /// two against the relay source of the new node. So only one life is live at a time. A message of the new
    /// node always takes a higher number than each message of the old
    /// node.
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
        let old = self.node.lock().ok().and_then(|mut node| node.take());
        if let Some(old) = old {
            old.life.end();
            self.offers.forget_profile(&old.dir);
        }
        let life = ProfileLife::new();
        if let Ok(mut node) = self.node.lock() {
            *node = Some(NodeSlot {
                profile_id: profile_id.to_string(),
                dir: dir.to_path_buf(),
                source: source.clone(),
                life: Arc::clone(&life),
                stack: Arc::downgrade(stack),
                sent: Arc::new(Mutex::new(None)),
            });
        }
        self.offers.block_differing(dir, &source, &life);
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

    /// Each peer with a recorded cause of the profile `profile_id`, and
    /// the cause.
    ///
    /// The causes belong to the life of the node in the slot. The call
    /// therefore reads them only when the slot holds the node of
    /// `profile_id`. It holds the life of that node over the read. A
    /// profile with no node, a node of another profile, and a life that
    /// ended give an empty list. So the list never holds a cause of
    /// another profile. The list has no order.
    pub fn causes_of_profile(&self, profile_id: &str) -> Vec<(DeviceId, &'static str)> {
        #[cfg(feature = "net-tailcat")]
        {
            // The slot is a short lock: the call ends it before the wait
            // for the life.
            let life = self.node.lock().ok().and_then(|node| {
                node.as_ref()
                    .filter(|slot| slot.profile_id == profile_id)
                    .map(|slot| Arc::clone(&slot.life))
            });
            let Some(life) = life else {
                return Vec::new();
            };
            let Some(_live) = life.hold() else {
                return Vec::new();
            };
            self.offers.causes()
        }
        #[cfg(not(feature = "net-tailcat"))]
        {
            let _ = profile_id;
            Vec::new()
        }
    }

    /// The own side of an exchange, while a node runs.
    ///
    /// The own side reads the token of the node at each compose. It holds
    /// no copy of the token.
    pub(crate) fn own_side(&self) -> Option<OwnSide> {
        #[cfg(feature = "net-tailcat")]
        {
            let (stack, dir, source, life) = {
                let node = self.node.lock().ok()?;
                let slot = node.as_ref()?;
                (
                    slot.stack.clone(),
                    slot.dir.clone(),
                    slot.source.clone(),
                    Arc::clone(&slot.life),
                )
            };
            stack.upgrade()?.as_tailcat()?;
            let token: TokenRead = Arc::new(move || Some(stack.upgrade()?.as_tailcat()?.token()));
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

    /// The linked Points that get one dial for the own offer now.
    ///
    /// A Service with no running node dials no Point. Otherwise the
    /// Points are the records of the trust store that
    /// [`PathOffers::dial_points`] keeps. `open` holds the Points with an
    /// open linked Session.
    pub(crate) fn dials_due(&self, open: &[DeviceId]) -> Vec<DeviceId> {
        #[cfg(feature = "net-tailcat")]
        {
            let Some(own) = self.own_side() else {
                return Vec::new();
            };
            let linked: Vec<DeviceId> = match self.trust_store.lock() {
                Ok(store) => store
                    .peers()
                    .map(|record| record.device_id.clone())
                    .collect(),
                Err(_) => return Vec::new(),
            };
            self.offers.dial_points(&own, linked, open)
        }
        #[cfg(not(feature = "net-tailcat"))]
        {
            let _ = open;
            Vec::new()
        }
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
    /// is open then. An offer that the peer refused and a `path_none`
    /// answer set nothing, so they start no loop.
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
                        let session = StreamSession::of(&sender);
                        let end = paths.offers.open(&mut stream, &own, &peer, &session).await;
                        let wanted = mark.end();
                        paths.settle(&peer, end).await;
                        wanted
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
    /// one reads the saved peers inside its own step. A list that is
    /// equal to the last list that the node took does not go to the node
    /// again. The answer is false when no node runs or the node refused
    /// the list.
    ///
    /// The call does not wait for the Sessions of a Point that the list
    /// drops. The Service gives each list through [`Self::submit_peers`].
    pub fn apply_peers(&self) -> bool {
        #[cfg(feature = "net-tailcat")]
        {
            let Some(life) = self.node_life() else {
                return false;
            };
            // The read of the saved peers and the call of the node are one
            // step. The step holds the life of the profile. A second call waits,
            // so an older list never lands after a newer one. The node
            // takes the list only while the profile lives.
            let Some(_live) = life.hold() else {
                return false;
            };
            match self.plan_peers() {
                Some(plan) if Arc::ptr_eq(&plan.life, &life) => self.apply_plan(plan),
                _ => false,
            }
        }
        #[cfg(not(feature = "net-tailcat"))]
        false
    }

    /// The life of the node in the slot.
    #[cfg(feature = "net-tailcat")]
    fn node_life(&self) -> Option<Arc<ProfileLife>> {
        self.node
            .lock()
            .ok()?
            .as_ref()
            .map(|slot| Arc::clone(&slot.life))
    }

    /// Read the saved peers and the trust store one time, and make the
    /// peer list of the node.
    ///
    /// The caller holds the life of the node. The read deletes each peer
    /// file that does not parse. A saved token that the library does not
    /// read is such a file. Its Point then has no entry, and the next
    /// exchange writes the file again. The answer is `None` when no node
    /// runs or the trust store is not readable.
    #[cfg(feature = "net-tailcat")]
    fn plan_peers(&self) -> Option<PeerPlan> {
        let (stack, dir, life, sent) = self.node.lock().ok().and_then(|node| {
            node.as_ref().and_then(|slot| {
                Some((
                    slot.stack.upgrade()?,
                    slot.dir.clone(),
                    Arc::clone(&slot.life),
                    Arc::clone(&slot.sent),
                ))
            })
        })?;
        stack.as_tailcat()?;
        let saved: Vec<(DeviceId, PeerFile)> = saved_peers(&dir)
            .into_iter()
            .filter(|(id, file)| {
                let read = lptr_transport::tailcat::token_reads(&file.peer_token);
                if !read {
                    // The line names no token and no key.
                    tracing::debug!(
                        "the peer file of {} holds a token that the library does not read; the Service deletes it",
                        id.short()
                    );
                    let _ = std::fs::remove_file(peer_path(&dir, id));
                }
                read
            })
            .collect();
        let (names, trusted): (
            HashMap<DeviceId, String>,
            std::collections::HashSet<DeviceId>,
        ) = {
            let store = self.trust_store.lock().ok()?;
            (
                saved
                    .iter()
                    .filter_map(|(id, _)| {
                        store
                            .get(id)
                            .map(|record| (id.clone(), record.display_name.clone()))
                    })
                    .collect(),
                store
                    .peers()
                    .map(|record| record.device_id.clone())
                    .collect(),
            )
        };
        let untrusted = saved
            .iter()
            .filter(|(id, _)| !names.contains_key(id))
            .map(|(id, _)| id.clone())
            .collect();
        // A blocked Point gets no entry. Its peer file stays.
        let list = saved
            .into_iter()
            .filter(|(id, _)| !self.offers.blocked(id))
            .filter_map(|(id, file)| {
                let name = names.get(&id)?.clone();
                Some(SentPeer {
                    id,
                    name,
                    token: file.peer_token,
                    client_key: file.peer_client_key,
                    own_client_key: file.own_client_key,
                })
            })
            .collect();
        Some(PeerPlan {
            stack,
            dir,
            life,
            sent,
            trusted,
            untrusted,
            list,
        })
    }

    /// Give the list of `plan` to the node.
    ///
    /// The caller holds the life of the node of the plan. The step reads
    /// the trust store no more: the plan holds the records. A Point with no
    /// record loses its peer file and its state here. A list that is equal
    /// to the last list of the node does not go to the node again. The
    /// answer is false when the node refused the list.
    #[cfg(feature = "net-tailcat")]
    fn apply_plan(&self, plan: PeerPlan) -> bool {
        let Some(node) = plan.stack.as_tailcat() else {
            return false;
        };
        // A Point with no record keeps no peer file and no state here.
        // Its entry is not in the list, so the node drops its client and
        // each connection of that client.
        self.offers
            .retain_peers(&|peer| plan.trusted.contains(peer));
        for id in &plan.untrusted {
            match std::fs::remove_file(peer_path(&plan.dir, id)) {
                Ok(()) => tracing::debug!("removed the peer file of {}", id.short()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => tracing::debug!("the peer file of {}: {e}", id.short()),
            }
        }
        // The life of the profile orders the steps. So the last list
        // cannot change between this read and the write below.
        match plan.sent.lock() {
            Ok(last) if last.as_ref() == Some(&plan.list) => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
        let entries: Vec<lptr_transport::tailcat::TailcatPeer> = plan
            .list
            .iter()
            .map(|peer| lptr_transport::tailcat::TailcatPeer {
                name: peer.name.clone(),
                token: peer.token.clone(),
                client_key: peer.client_key.clone(),
                own_client_key: peer.own_client_key.clone(),
            })
            .collect();
        #[cfg(any(test, feature = "test-util"))]
        self.offers.wait_at(PathStop::PeerList);
        let (taken, applied) = match node.set_peers(entries) {
            Ok(()) => (Some(plan.list), true),
            Err(e) => {
                tracing::debug!("the peer list of the Tailcat node: {e}");
                (None, false)
            }
        };
        match plan.sent.lock() {
            Ok(mut last) => *last = taken,
            Err(_) => return false,
        }
        applied
    }

    /// The Points of the last list of the node that leave the list of
    /// `plan`. The client keys that leave the list come second.
    ///
    /// A Point leaves when the new list has no entry of it. A Point with
    /// an entry and a new client key is a kept Point: it does not leave.
    /// A client key leaves when no entry of the new list holds it. So the
    /// old key of a kept Point can leave.
    #[cfg(feature = "net-tailcat")]
    fn dropped(plan: &PeerPlan) -> (Vec<DeviceId>, Vec<String>) {
        let Ok(last) = plan.sent.lock() else {
            return (Vec::new(), Vec::new());
        };
        let mut points = Vec::new();
        let mut keys: Vec<String> = Vec::new();
        for old in last.iter().flatten() {
            if !plan.list.iter().any(|new| new.id == old.id) {
                points.push(old.id.clone());
            }
            let held = plan.list.iter().any(|new| new.client_key == old.client_key);
            if !held && !keys.contains(&old.client_key) {
                keys.push(old.client_key.clone());
            }
        }
        (points, keys)
    }

    /// Ask the follow task for a new peer list of the node, and wait for
    /// the step that gives it.
    ///
    /// The step reads the saved peers after this call. The wait ends at
    /// [`SUBMIT_WAIT`], or when the follow task ends. With no node, the
    /// call does nothing. With a node and no follow task, the call gives
    /// the list itself, and does not wait for a Session.
    #[cfg(feature = "net-tailcat")]
    pub(crate) async fn submit_peers(self: &Arc<Self>) {
        use std::sync::atomic::Ordering;
        if self.node_life().is_none() {
            return;
        }
        if self.submissions.followers.load(Ordering::SeqCst) == 0 {
            let paths = Arc::clone(self);
            let _ = tokio::task::spawn_blocking(move || paths.apply_peers()).await;
            return;
        }
        let mut covered = self.submissions.covered.subscribe();
        let wanted = self.submissions.asked.fetch_add(1, Ordering::SeqCst) + 1;
        self.submissions.wake.notify_one();
        let _ = tokio::time::timeout(SUBMIT_WAIT, covered.wait_for(|done| *done >= wanted)).await;
    }

    /// Mark each submitted list up to `asked` as covered.
    #[cfg(feature = "net-tailcat")]
    fn cover(&self, asked: u64) {
        self.submissions
            .covered
            .send_modify(|done| *done = (*done).max(asked));
    }

    /// Follow the trust store and the submitted lists for the node
    /// `stack`.
    ///
    /// Each trust event of `events`, and each list of
    /// [`Self::submit_peers`], gives the node a new peer list. So the
    /// allow list of the tunnel server follows the trust store. A lost
    /// event gives a new subscription and one more list. The task ends at
    /// the close of the node or of the hub.
    ///
    /// One step reads the trust store one time. The list of that read
    /// can drop the entry of a Point. The step then waits first for the
    /// end of each connection of that Point in `connections`. It then
    /// waits for the end of each tunnel connection of each client key
    /// that leaves the list. A tunnel connection ends when the far Point
    /// closed it too. So the close of the Sessions reaches the far Point
    /// before the node drops the key. Both waits end within
    /// [`DROP_SESSION_WAIT`]. Only then does the list of that read go to
    /// the node. A Point that keeps its entry with a new client key does
    /// not leave. Its old key waits only for its tunnel connections. A
    /// list that drops no entry and no key goes to the node at once.
    ///
    /// The task belongs to the node `stack`. Its plan goes only to that
    /// node. The task ends when the node closes, when the profile ends,
    /// or when another node takes the slot. It applies no plan after
    /// that.
    #[cfg(feature = "net-tailcat")]
    pub(crate) async fn follow_trust(
        self: Arc<Self>,
        changes: Arc<crate::watch::ChangeHub>,
        mut events: crate::watch::Subscription,
        stack: std::sync::Weak<dyn lptr_transport::stack::NetworkStack>,
        connections: crate::session_lifecycle::ConnectionMap,
    ) {
        use std::sync::atomic::Ordering;
        let _follower = Follower::new(&self.submissions);
        loop {
            let event = tokio::select! {
                event = events.next() => Some(event),
                () = self.submissions.wake.notified() => None,
            };
            match event {
                Some(Err(crate::watch::SubscriptionEnd::Lagged)) => {
                    events = changes.subscribe(&[crate::watch::Source::Trust]);
                }
                Some(Err(crate::watch::SubscriptionEnd::Closed)) => break,
                Some(Ok(_)) | None => {}
            }
            if stack.upgrade().is_none_or(|stack| stack.is_closed()) {
                // A follow task of a new node can run. It takes the wake
                // that this task took.
                self.submissions.wake.notify_one();
                break;
            }
            let asked = self.submissions.asked.load(Ordering::SeqCst);
            if !self.follow_step(&connections, &stack).await {
                // A follow task of a new node can run. It takes the wake
                // that this task took.
                self.submissions.wake.notify_one();
                break;
            }
            self.cover(asked);
        }
        self.cover(self.submissions.asked.load(Ordering::SeqCst));
    }

    /// One step of [`Self::follow_trust`] for the node `own`. The answer
    /// is false when the task ends. A plan of another node ends it. The
    /// end of the life of the node and a failed task end it too.
    #[cfg(feature = "net-tailcat")]
    async fn follow_step(
        self: &Arc<Self>,
        connections: &crate::session_lifecycle::ConnectionMap,
        own: &std::sync::Weak<dyn lptr_transport::stack::NetworkStack>,
    ) -> bool {
        let paths = Arc::clone(self);
        let Ok(plan) = tokio::task::spawn_blocking(move || {
            #[cfg(any(test, feature = "test-util"))]
            paths.offers.wait_at(PathStop::FollowRead);
            let life = paths.node_life()?;
            let _live = life.hold()?;
            paths
                .plan_peers()
                .filter(|plan| Arc::ptr_eq(&plan.life, &life))
        })
        .await
        else {
            return false;
        };
        let Some(plan) = plan else {
            return true;
        };
        let (points, keys) = Self::dropped(&plan);
        if !points.is_empty() || !keys.is_empty() {
            let deadline = tokio::time::Instant::now() + DROP_SESSION_WAIT;
            crate::session_lifecycle::wait_for_connections_of(
                connections,
                &points,
                deadline.saturating_duration_since(tokio::time::Instant::now()),
            )
            .await;
            let stack = Arc::clone(&plan.stack);
            let deadline = deadline.into_std();
            let closed = tokio::task::spawn_blocking(move || {
                stack
                    .as_tailcat()
                    .is_none_or(|node| node.wait_for_closes(&keys, deadline))
            })
            .await;
            if closed.is_err() {
                return false;
            }
        }
        let paths = Arc::clone(self);
        let own = own.clone();
        tokio::task::spawn_blocking(move || {
            #[cfg(any(test, feature = "test-util"))]
            paths.offers.wait_at(PathStop::FollowApply);
            // The check of the node and the apply hold one life. So the
            // node of the plan stays in the slot until the apply ends.
            let life = Arc::clone(&plan.life);
            let Some(_live) = life.hold() else {
                return false;
            };
            if !std::ptr::addr_eq(Arc::as_ptr(&plan.stack), own.as_ptr()) {
                return false;
            }
            paths.apply_plan(plan);
            true
        })
        .await
        .unwrap_or(false)
    }

    /// Give the outcome of one exchange to the node and to the log.
    ///
    /// A save gives the node a new list. A blocked peer gives the node a
    /// list without its entry, whatever the end of the exchange. An
    /// exchange can set the block and then end broken, for example. The
    /// list takes the drop path of the node.
    pub(crate) async fn settle(self: &Arc<Self>, peer: &DeviceId, end: ExchangeEnd) {
        #[cfg(feature = "net-tailcat")]
        if end == ExchangeEnd::Saved || self.offers.blocked(peer) {
            self.submit_peers().await;
        }
        match end {
            ExchangeEnd::Saved => {
                tracing::debug!("the path offer of {} is saved", peer.short());
            }
            ExchangeEnd::Broken => {
                tracing::debug!(
                    "the path stream of {} broke its order; nothing is saved",
                    peer.short()
                );
            }
            ExchangeEnd::Kept
            | ExchangeEnd::Stale
            | ExchangeEnd::Closed
            | ExchangeEnd::Nothing
            | ExchangeEnd::Refused(_)
            | ExchangeEnd::WriteFailed => {}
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

    /// Answer one `path` stream that a peer opened on the Session
    /// `session`.
    ///
    /// A Service with no running Tailcat node answers `path_none`.
    pub(crate) async fn answer_stream(
        self: Arc<Self>,
        mut stream: crate::StreamHandle,
        peer: DeviceId,
        session: StreamSession,
    ) {
        let own = self.own_side();
        let end = self
            .offers
            .answer(&mut stream, own.as_ref(), &peer, &session)
            .await;
        self.settle(&peer, end).await;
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
    /// after the end. The test uses handshakes with a bound and no lower
    /// bound on a wait time.
    ///
    /// Falsification: let `ProfileLife::end` take the lock with `try_lock`.
    /// The end then returns while the step holds the life, and the test
    /// goes RED.
    #[cfg(feature = "net-tailcat")]
    #[test]
    fn the_end_of_a_life_waits_for_a_running_step() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;
        let life = ProfileLife::new();
        let ended = std::sync::Arc::new(AtomicBool::new(false));
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let step = {
            let life = std::sync::Arc::clone(&life);
            let ended = std::sync::Arc::clone(&ended);
            std::thread::spawn(move || {
                let guard = life.hold().expect("the life holds");
                held_tx.send(()).unwrap();
                go_rx
                    .recv_timeout(Duration::from_secs(10))
                    .expect("the test lets the step go");
                let ended_while_held = ended.load(Ordering::SeqCst);
                drop(guard);
                ended_while_held
            })
        };
        held_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the step holds the life");
        let (end_tx, end_rx) = std::sync::mpsc::channel();
        let ender = {
            let life = std::sync::Arc::clone(&life);
            let ended = std::sync::Arc::clone(&ended);
            std::thread::spawn(move || {
                life.end();
                ended.store(true, Ordering::SeqCst);
                end_tx.send(()).unwrap();
            })
        };
        // A correct end stays blocked here. A slow thread only makes the
        // wait longer, so it never fails a correct end.
        let early = end_rx.recv_timeout(Duration::from_millis(200)).is_ok();
        go_tx.send(()).unwrap();
        let ended_while_held = step.join().unwrap();
        if !early {
            end_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("the end returns after the step");
        }
        ender.join().unwrap();
        assert!(
            !early,
            "the end does not return while the step holds the life"
        );
        assert!(!ended_while_held, "the step sees the live profile");
        assert!(life.hold().is_none(), "the life is over after the end");
    }

    /// A path exchange with a linked Point is open and held. Its stream
    /// open waits for the reply of the Session. The dial task for the own
    /// offer then runs to its end. It fails, as the Point has no Path.
    /// The task keeps no trigger for one more exchange: before the
    /// release, the open exchange still holds no wanted mark. After the
    /// release, no second exchange opens.
    ///
    /// Falsification: let the dial task open an exchange before and after
    /// its dial. The open exchange then keeps a wanted mark, and the test
    /// goes RED.
    #[cfg(feature = "net-tailcat")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lan_tailcat_the_dial_task_keeps_no_trigger_during_a_held_exchange() {
        use std::time::Duration;
        let tmp = tempfile::TempDir::new().unwrap();
        let node_dir = tempfile::TempDir::new().unwrap();
        let daemon = std::sync::Arc::new(crate::Daemon::start(tmp.path().to_path_buf()).unwrap());
        let key = lptr_identity::SpkiDer::from(vec![44u8; 91]);
        let peer = lptr_identity::DeviceId::from_spki(key.as_bytes());
        daemon
            .trust_store()
            .lock()
            .unwrap()
            .insert(lptr_trust::store::PeerRecord {
                device_id: peer.clone(),
                public_key_spki: key,
                display_name: "held".to_string(),
                linked_at: 1000,
                last_seen: 1000,
                control_grant: None,
                control_link: Some(lptr_trust::store::ControlLink { since: 1000 }),
            })
            .unwrap();
        let (stack, _) = crate::network::tailcat::tests::start_closed_node();
        let paths = std::sync::Arc::clone(daemon.tailcat_paths());
        paths.set_node("cat", node_dir.path(), &stack);
        let (sender, mut session) = tokio::sync::mpsc::channel(4);
        daemon
            .session_channels
            .lock()
            .unwrap()
            .insert(peer.clone(), sender);

        // The exchange opens its stream. The test keeps the reply, so the
        // exchange stays open.
        daemon.offer_path(&peer);
        let reply = match tokio::time::timeout(Duration::from_secs(10), session.recv()).await {
            Ok(Some(crate::SessionCmd::OpenStream { purpose, reply })) => {
                assert_eq!(purpose, lptr_proto::PATH_STREAM_PURPOSE);
                reply
            }
            _ => panic!("the exchange opens one path stream within 10 s"),
        };
        assert_eq!(
            paths.opening.lock().unwrap().get(&peer),
            Some(&false),
            "one open exchange with no wanted mark"
        );

        // The dial task runs to its end while the exchange is held.
        daemon.spawn_offer_dial(peer.clone());
        let task = {
            let mut overlay = daemon.overlay_state.lock().unwrap();
            assert_eq!(overlay.tasks.len(), 1, "one dial task");
            overlay.tasks.pop().unwrap()
        };
        tokio::time::timeout(Duration::from_secs(60), task)
            .await
            .expect("the dial task ends within 60 s")
            .expect("the dial task does not panic");
        assert_eq!(daemon.dial_count(), 1, "one walk");
        assert_eq!(
            paths.opening.lock().unwrap().get(&peer),
            Some(&false),
            "the dial task keeps no trigger for one more exchange"
        );

        // The release ends the exchange, and no second exchange opens.
        drop(reply);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while paths.opening.lock().unwrap().contains_key(&peer)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !paths.opening.lock().unwrap().contains_key(&peer),
            "the exchange ends after the release"
        );
        assert!(
            session.try_recv().is_err(),
            "no second exchange opens a stream"
        );
        paths.clear_node("cat");
    }
}
