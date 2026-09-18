//! Shared test helpers for the daemon simulation tests.
//!
//! The helpers build software signers, seed trust records, and run the
//! handshake of the current version over a byte stream. No real network
//! takes part.

pub mod exec;

use std::sync::{Arc, Mutex};

use lptr_identity::{DeviceId, DeviceSigner, SoftwareSigner, SpkiDer};
use lptr_secure::{
    ClientPolicy, DialKind, HandshakeOutcome, LinkGate, SecureError, ServerConfigs, TrustLookup,
    TrustState,
};
use lptr_trust::store::{PeerRecord, TrustStore};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{client, server};

/// One end of a test: a signer and its public key.
#[allow(dead_code)]
pub struct Party {
    /// The device signer of this end.
    pub signer: Arc<SoftwareSigner>,
    /// The SubjectPublicKeyInfo DER of the signer key.
    pub spki: SpkiDer,
}

#[allow(dead_code)]
impl Party {
    /// Build an end with a fresh key.
    pub fn new() -> Self {
        let signer = Arc::new(SoftwareSigner::generate().expect("generate must succeed"));
        let spki = signer.public_key();
        Self { signer, spki }
    }

    /// Return the signer as the shared interface.
    pub fn signer(&self) -> Arc<dyn DeviceSigner> {
        Arc::clone(&self.signer) as Arc<dyn DeviceSigner>
    }

    /// Return the Device ID of this end.
    pub fn device_id(&self) -> DeviceId {
        DeviceId::from_spki(self.spki.as_bytes())
    }

    /// Return a trust record for this end.
    pub fn record(&self, display_name: &str) -> PeerRecord {
        PeerRecord {
            device_id: self.device_id(),
            public_key_spki: self.spki.clone(),
            display_name: display_name.to_string(),
            linked_at: 1000,
            last_seen: 1000,
            control_grant: None,
            control_link: Some(lptr_trust::store::ControlLink { since: 1000 }),
        }
    }
}

/// A trust store over a fixed set of keys.
#[allow(dead_code)]
pub struct TestTrust {
    /// The keys that answer `Known`.
    pub known: Vec<SpkiDer>,
}

impl TrustLookup for TestTrust {
    fn lookup(&self, spki_der: &[u8]) -> TrustState {
        if self.known.iter().any(|key| key.as_bytes() == spki_der) {
            TrustState::Known
        } else {
            TrustState::Unknown
        }
    }
}

/// A link gate with a fixed answer.
#[allow(dead_code)]
pub struct TestGate(pub bool);

impl LinkGate for TestGate {
    fn may_link_now(&self) -> bool {
        self.0
    }
}

/// Accept one connection as the listener of `party`.
///
/// The listener admits the keys of `known` on a linked dial. It answers the
/// link gate with `gate_open` on a link dial. The preamble of the
/// dialer selects the policy.
#[allow(dead_code)]
pub async fn accept_as<S>(
    stream: S,
    party: &Party,
    known: Vec<SpkiDer>,
    gate_open: bool,
) -> Result<(server::TlsStream<S>, HandshakeOutcome), SecureError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let trust: Arc<dyn TrustLookup> = Arc::new(TestTrust { known });
    let gate: Arc<dyn LinkGate> = Arc::new(TestGate(gate_open));
    let configs = ServerConfigs::new(party.signer(), trust, gate)?;
    lptr_secure::accept(stream, &configs).await
}

/// A trust store that answers `Unknown` after a delay.
///
/// The lookup runs inside the handshake of the listener. The delay moves
/// the refusal behind the moment the dialer finishes its own handshake.
/// The call blocks its thread, so a test that uses it needs a runtime with
/// more than one worker.
#[allow(dead_code)]
pub struct SlowTrust {
    /// How long the lookup takes.
    pub delay: std::time::Duration,
}

impl TrustLookup for SlowTrust {
    fn lookup(&self, _spki_der: &[u8]) -> TrustState {
        std::thread::sleep(self.delay);
        TrustState::Unknown
    }
}

/// Accept one connection as a listener that refuses after `delay`.
///
/// The listener knows no key and keeps its link gate closed, so it
/// refuses every dialer. On a linked dial the slow trust lookup holds the
/// refusal back by `delay`.
#[allow(dead_code)]
pub async fn accept_as_refusing_late<S>(
    stream: S,
    party: &Party,
    delay: std::time::Duration,
) -> Result<(server::TlsStream<S>, HandshakeOutcome), SecureError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let trust: Arc<dyn TrustLookup> = Arc::new(SlowTrust { delay });
    let gate: Arc<dyn LinkGate> = Arc::new(TestGate(false));
    let configs = ServerConfigs::new(party.signer(), trust, gate)?;
    lptr_secure::accept(stream, &configs).await
}

/// Dial the listener as `party` and pin the target Device ID.
///
/// The dial declares the linked intent, as a session with a linked peer
/// does.
#[allow(dead_code)]
pub async fn dial_as<S>(
    stream: S,
    party: &Party,
    target: DeviceId,
) -> Result<(client::TlsStream<S>, HandshakeOutcome), SecureError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let config = lptr_secure::client_config(party.signer(), ClientPolicy::Target(target))?;
    lptr_secure::connect(stream, config, DialKind::Linked).await
}

/// Make the socket answer with a TCP reset when it closes.
///
/// The `SO_LINGER` option with a zero timeout turns the close of the
/// socket into a reset. The setter of tokio is deprecated, so the helper
/// calls the system directly. A test that ends a connection this way
/// gives the dialer a reset instead of an end of file.
#[allow(dead_code)]
pub fn set_reset_on_close(stream: &tokio::net::TcpStream) {
    use std::os::fd::AsRawFd;

    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: the descriptor belongs to the live stream. The pointer
    // names a value of the type that `SO_LINGER` expects. The length is
    // the size of that value.
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            std::ptr::from_ref(&linger).cast(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "the linger option must apply");
}

/// Seed the trust store of a daemon with one peer record.
#[allow(dead_code)]
pub fn seed_trust(store: &Arc<Mutex<TrustStore>>, record: PeerRecord) {
    let mut ts = store.lock().expect("the trust store lock must hold");
    ts.insert(record).expect("the record must be written");
}
