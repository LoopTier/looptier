//! Every daemon constructor installs the LoopTier crypto provider.
//!
//! The install must happen before any transport starts. The transports run
//! after the constructor returns, so a test checks the process default
//! right after the constructor.
//!
//! Three constructors reach the install. The default constructor builds
//! the software identity. The injected constructor takes a signer of
//! another crate. The loading constructor reads an identity that already
//! exists. Each one has its own case here.
//!
//! nextest gives every test its own process. No other test installs a
//! provider in that process, so the first assertion of each case holds.
//!
//! Falsification: remove the `install_default_provider` call from
//! `Daemon::start_with_hostname` in `crates/lptr-daemon/src/lib.rs`. The
//! process default stays empty and the "must install a default" assertion
//! of the default case goes RED. Remove the same call from
//! `Daemon::start_with_signer` and the injected case goes RED. Remove the
//! same call from `Daemon::load` and the loading case goes RED.

mod support;

use std::sync::Arc;

use lptr_identity::keystore::SystemHostname;
use lptr_identity::{DeviceSigner, FileKeyStore};
use rustls::NamedGroup;
use rustls::crypto::CryptoProvider;
use support::external_signer::{EXTERNAL_SIGNER_TYPE, ExternalSigner};

/// The display name of the injected case.
const INJECTED_NAME: &str = "Provider Point";

/// Assert that the process default is the LoopTier provider.
///
/// `CryptoProvider::install_default` stores an `Arc` of its own, so the
/// two handles are never the same allocation. The check compares what the
/// two providers offer instead.
fn assert_default_is_ours() {
    let installed = CryptoProvider::get_default().expect("the constructor must install a default");
    let ours = lptr_secure::crypto_provider();

    let installed_groups: Vec<NamedGroup> = installed.kx_groups.iter().map(|g| g.name()).collect();
    let our_groups: Vec<NamedGroup> = ours.kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(
        installed_groups, our_groups,
        "the default must offer the LoopTier key exchange groups"
    );

    let installed_suites: Vec<_> = installed.cipher_suites.iter().map(|s| s.suite()).collect();
    let our_suites: Vec<_> = ours.cipher_suites.iter().map(|s| s.suite()).collect();
    assert_eq!(
        installed_suites, our_suites,
        "the default must offer the LoopTier cipher suites"
    );

    // The LoopTier provider is `aws-lc-rs`. EasyTier brings `ring`, which has
    // no post-quantum hybrid group. This group proves the default is ours.
    assert!(
        installed_groups.contains(&NamedGroup::X25519MLKEM768),
        "the default must carry the post-quantum hybrid group"
    );
}

/// The default constructor makes the LoopTier provider the process default.
#[test]
fn default_installed_before_transports() {
    assert!(
        CryptoProvider::get_default().is_none(),
        "no provider may be installed before the daemon starts"
    );

    let tmp = tempfile::tempdir().expect("temporary data directory");
    // The constructor starts no task and no process. The drop at the end of
    // the test releases the daemon and the data directory.
    let daemon = lptr_daemon::Daemon::start(tmp.path().to_path_buf()).expect("daemon start");

    assert_default_is_ours();

    drop(daemon);
}

/// The injected constructor makes the LoopTier provider the process default.
///
/// The signer of this case lives outside the identity crate. It builds its
/// key with the crypto library, not with a TLS provider, so it installs
/// nothing of its own. The provider therefore appears only after the
/// constructor runs.
#[test]
fn default_installed_by_the_injected_constructor() {
    assert!(
        CryptoProvider::get_default().is_none(),
        "no provider may be installed before the daemon starts"
    );

    let key_dir = tempfile::tempdir().expect("temporary key store directory");
    let signer: Arc<dyn DeviceSigner> =
        Arc::new(ExternalSigner::open(key_dir.path()).expect("the key must open"));
    assert!(
        CryptoProvider::get_default().is_none(),
        "the signer of another crate may install no provider"
    );

    let tmp = tempfile::tempdir().expect("temporary data directory");
    let daemon = lptr_daemon::Daemon::start_with_signer(
        tmp.path().to_path_buf(),
        EXTERNAL_SIGNER_TYPE,
        signer,
        INJECTED_NAME,
    )
    .expect("the service must start on the injected signer");

    assert_default_is_ours();

    drop(daemon);
}

/// The loading constructor makes the LoopTier provider the process default.
///
/// The case writes the identity first, with the key store of the identity
/// crate. That crate builds the key with the crypto library, so it
/// installs no TLS provider of its own. The constructor then reads that
/// identity, and it must install the process default on its own path.
#[test]
fn default_installed_by_the_loading_constructor() {
    assert!(
        CryptoProvider::get_default().is_none(),
        "no provider may be installed before the daemon starts"
    );

    let tmp = tempfile::tempdir().expect("temporary data directory");
    let store = FileKeyStore::new(tmp.path().to_path_buf());
    let written = store
        .load_or_create(&SystemHostname)
        .expect("the key store must write an identity");
    assert!(
        CryptoProvider::get_default().is_none(),
        "the key store may install no provider"
    );

    // The constructor loads the identity that already exists. It creates
    // none, so a `None` answer would leave the install unproven.
    let daemon = lptr_daemon::Daemon::load(tmp.path().to_path_buf())
        .expect("the load must succeed")
        .expect("the load must find the identity of the key store");
    assert_eq!(
        daemon.identity().device_id(),
        written.device_id(),
        "the load must return the identity that the key store wrote"
    );

    assert_default_is_ours();

    drop(daemon);
}
