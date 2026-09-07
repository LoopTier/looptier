//! The service runs on a signer that another crate owns.
//!
//! The signer of these cases lives in `support/external_signer.rs`. It
//! stands for the App of a platform: it holds the private key in its own
//! store, and the core sees the three operations of the interface only.
//!
//! The cases drive two real services. One starts through the signer
//! constructor, the other through the default constructor. They pair over
//! a real TLS 1.3 handshake and then ping each other.

mod support;

use std::sync::Arc;

use lptr_daemon::Daemon;
use lptr_identity::{DeviceId, DeviceSigner, KeyResidency, SignError, SpkiDer};
use support::external_signer::{EXTERNAL_SIGNER_TYPE, ExternalSigner};
use support::live_pair::{STEP_BOUND, Service, holds_bytes, pair_the_two, ping_the_target};
use tempfile::TempDir;

/// The display name of the service that the external signer drives.
const EXTERNAL_NAME: &str = "External App";

/// Start a service that runs on the external signer.
///
/// The key store of the signer stands beside the data directory. The
/// caller keeps the returned directory for the life of the case.
fn external_service() -> (Service, TempDir) {
    let key_dir = TempDir::new().expect("the key store directory must open");
    let signer: Arc<dyn DeviceSigner> =
        Arc::new(ExternalSigner::open(key_dir.path()).expect("the external key must open"));
    let service = Service::with_signer(EXTERNAL_SIGNER_TYPE, signer, EXTERNAL_NAME);
    (service, key_dir)
}

// ---------------------------------------------------------------------------
// The cases
// ---------------------------------------------------------------------------

/// A service on an external signer pairs and pings a software service.
///
/// The signer of the requester lives outside the identity crate. It signs
/// every handshake of the requester. The two services must derive their
/// Device IDs the same way. They must pair over the exporter symbols, and
/// then carry a ping on a paired session.
///
/// Falsification: let `EcdsaP256Signer::sign` return a fixed byte string
/// in `lptr-secure/src/signer_key.rs`, in place of the call to the device
/// signer. The listener then cannot verify the key of the requester, the
/// pairing dial fails, and the case goes RED.
#[tokio::test]
async fn pairing_through_start_with_signer() {
    let (external, _key_dir) = external_service();
    let software = Service::software();

    // The identity file of the external service names its signer.
    let text = external.identity_text();
    assert!(
        text.contains(&format!("signer = \"{EXTERNAL_SIGNER_TYPE}\"")),
        "the file must name the external signer: {text}"
    );
    assert!(
        !text.contains("private_key_pkcs8"),
        "the file must hold no private key: {text}"
    );

    // Both services derive the Device ID from the public key.
    assert_eq!(
        external.device_id(),
        DeviceId::from_spki(external.daemon.identity().public_key().as_bytes()),
        "the external Device ID must come from its public key"
    );
    assert_eq!(
        software.device_id(),
        DeviceId::from_spki(software.daemon.identity().public_key().as_bytes()),
        "the software Device ID must come from its public key"
    );
    assert_ne!(
        external.device_id(),
        software.device_id(),
        "the two services must hold two identities"
    );

    pair_the_two(&external, &software).await;

    // Both trust stores hold the peer, with the pinned key.
    let stored = software
        .daemon
        .trust_store()
        .lock()
        .expect("the trust store lock must hold")
        .get(&external.device_id())
        .cloned()
        .expect("the target must store the requester");
    assert_eq!(
        stored.public_key_spki,
        external.daemon.identity().public_key().clone(),
        "the target must pin the key of the external signer"
    );
    assert_eq!(stored.display_name, EXTERNAL_NAME);
    assert!(
        external
            .daemon
            .trust_store()
            .lock()
            .expect("the trust store lock must hold")
            .get(&software.device_id())
            .is_some(),
        "the requester must store the target"
    );

    // The paired session carries a ping.
    let rtt = ping_the_target(&external, &software).await;
    assert!(
        rtt < STEP_BOUND,
        "the probe must measure a round trip: {rtt:?}"
    );
}

/// The identity file of an injected signer holds no private key.
///
/// The case restarts the service three times. It uses the same signer,
/// then a signer with another key, then the default constructor. The
/// second start must load the same identity. The other key and the
/// default constructor must both be refused.
///
/// Falsification: write `Some(...)` into `private_key_pkcs8` in
/// `FileKeyStore::create_with_signer` (`lptr-identity/src/keystore.rs`).
/// The file then carries a key field and the read below goes RED. A
/// second mutation: drop the public key comparison from
/// `FileKeyStore::read_with_signer`. The signer with another key then
/// takes over the file and the case goes RED again.
#[tokio::test]
async fn file_without_private_key() {
    let key_dir = TempDir::new().expect("the key store directory must open");
    let data_dir = TempDir::new().expect("the data directory must open");
    let signer: Arc<dyn DeviceSigner> =
        Arc::new(ExternalSigner::open(key_dir.path()).expect("the external key must open"));

    let first = Daemon::start_with_signer(
        data_dir.path().to_path_buf(),
        EXTERNAL_SIGNER_TYPE,
        Arc::clone(&signer),
        EXTERNAL_NAME,
    )
    .expect("the first start must write the file");
    let first_id = first.identity().device_id().clone();
    drop(first);

    // The file of the injected form holds the public fields only. The
    // signer of another crate keeps the private key in its own store.
    let text = std::fs::read_to_string(data_dir.path().join("identity").join("identity.toml"))
        .expect("the identity file must exist");
    assert!(
        text.contains(&format!("signer = \"{EXTERNAL_SIGNER_TYPE}\"")),
        "the file must name the injected signer: {text}"
    );
    assert!(
        !text.contains("private_key_pkcs8"),
        "the file must hold no private key: {text}"
    );

    // The same signer loads the same identity.
    let again = Daemon::start_with_signer(
        data_dir.path().to_path_buf(),
        EXTERNAL_SIGNER_TYPE,
        Arc::clone(&signer),
        "another name",
    )
    .expect("the second start must read the file");
    assert_eq!(
        again.identity().device_id(),
        &first_id,
        "the same signer must load the same identity"
    );
    assert_eq!(
        again.identity().display_name(),
        EXTERNAL_NAME,
        "the stored name must win over the argument"
    );
    drop(again);

    // A signer with another key cannot take the identity.
    let other_dir = TempDir::new().expect("the second key store must open");
    let other: Arc<dyn DeviceSigner> =
        Arc::new(ExternalSigner::open(other_dir.path()).expect("the second key must open"));
    let Err(error) = Daemon::start_with_signer(
        data_dir.path().to_path_buf(),
        EXTERNAL_SIGNER_TYPE,
        other,
        EXTERNAL_NAME,
    ) else {
        panic!("another key must be refused");
    };
    assert!(
        error.to_string().contains("does not belong to the signer"),
        "the refusal must name the signer: {error}"
    );

    // The default constructor names the signer type of the file.
    let Err(refusal) = Daemon::start(data_dir.path().to_path_buf()) else {
        panic!("the default constructor must refuse the file");
    };
    assert!(
        refusal.to_string().contains(EXTERNAL_SIGNER_TYPE),
        "the refusal must name the signer type: {refusal}"
    );
    assert!(
        refusal
            .to_string()
            .contains("needs the program that created it"),
        "the refusal must send the user to the App: {refusal}"
    );
}

/// The signer interface offers three operations and no key accessor.
///
/// The type below implements the whole trait with three methods. A fourth
/// required method would break this file at compile time. A method that
/// returns private key bytes would therefore show here first.
///
/// The three return types carry public data only. The public key is the
/// SubjectPublicKeyInfo DER. The signature is a DER value over the
/// message, and the residency is one word.
///
/// Falsification: add a fourth required method to `DeviceSigner` in
/// `lptr-identity/src/signer.rs`. This file then fails to compile and the
/// case goes RED.
#[test]
fn the_signer_trait_offers_three_operations() {
    /// A signer with the three operations and nothing else.
    struct MinimalSigner;

    impl DeviceSigner for MinimalSigner {
        fn public_key(&self) -> SpkiDer {
            SpkiDer::from(vec![0x30, 0x59])
        }

        fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, SignError> {
            Ok(vec![0x30, 0x44])
        }

        fn residency(&self) -> KeyResidency {
            KeyResidency::Software
        }
    }

    let signer: Arc<dyn DeviceSigner> = Arc::new(MinimalSigner);
    assert_eq!(signer.public_key().as_bytes(), &[0x30, 0x59]);
    assert_eq!(signer.sign(b"message"), Ok(vec![0x30, 0x44]));
    assert_eq!(signer.residency(), KeyResidency::Software);

    // The external signer of these cases keeps the same shape.
    let key_dir = TempDir::new().expect("the key store directory must open");
    let real: Arc<dyn DeviceSigner> =
        Arc::new(ExternalSigner::open(key_dir.path()).expect("the external key must open"));
    let public = real.public_key();
    assert!(
        public.as_bytes().len() > 32,
        "the public key must be a SubjectPublicKeyInfo document"
    );
    let signature = real.sign(b"message").expect("the signer must sign");
    assert!(!signature.is_empty(), "the signature must hold bytes");
    let stored = std::fs::read(ExternalSigner::key_path(key_dir.path()))
        .expect("the key file of the signer must exist");
    assert!(
        !holds_bytes(public.as_bytes(), &stored) && !holds_bytes(&signature, &stored),
        "no answer of the interface may carry the stored key"
    );
    assert_eq!(real.residency(), KeyResidency::Software);
}
