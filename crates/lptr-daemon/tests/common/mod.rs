//! Shared test helpers for the daemon simulation tests.
//!
//! The helpers build software signers, seed trust records, and run the
//! version 2 handshake over a byte stream. No real network takes part.

use std::sync::{Arc, Mutex};

use lptr_identity::{DeviceId, DeviceSigner, SoftwareSigner, SpkiDer};
use lptr_secure::{
    ClientPolicy, HandshakeOutcome, PairingGate, SecureError, SessionMode, TrustLookup, TrustState,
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
            paired_at: 1000,
            last_seen: 1000,
            control_grant: None,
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

/// A pairing gate with a fixed answer.
#[allow(dead_code)]
pub struct TestGate(pub bool);

impl PairingGate for TestGate {
    fn may_pair_now(&self) -> bool {
        self.0
    }
}

/// Accept one connection as the listener of `party`.
///
/// The listener admits the keys of `known` and answers the pairing gate with
/// `gate_open`.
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
    let gate: Arc<dyn PairingGate> = Arc::new(TestGate(gate_open));
    let config = lptr_secure::server_config(party.signer(), Arc::clone(&trust), Arc::clone(&gate))?;
    lptr_secure::accept(stream, config, trust.as_ref(), gate.as_ref()).await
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
/// The listener knows no key and keeps its pairing gate closed, so it
/// refuses every dialer. The delay holds the refusal back.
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
    let gate: Arc<dyn PairingGate> = Arc::new(TestGate(false));
    let config = lptr_secure::server_config(party.signer(), Arc::clone(&trust), Arc::clone(&gate))?;
    lptr_secure::accept(stream, config, trust.as_ref(), gate.as_ref()).await
}

/// Dial the listener as `party` and pin the target Device ID.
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
    lptr_secure::connect(stream, config, SessionMode::Paired).await
}

/// Seed the trust store of a daemon with one peer record.
#[allow(dead_code)]
pub fn seed_trust(store: &Arc<Mutex<TrustStore>>, record: PeerRecord) {
    let mut ts = store.lock().expect("the trust store lock must hold");
    ts.insert(record).expect("the record must be written");
}
