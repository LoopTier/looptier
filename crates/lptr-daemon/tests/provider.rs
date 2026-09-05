//! The daemon constructor installs the LoopTier crypto provider.
//!
//! The install must happen before any transport starts. The transports run
//! after the constructor returns, so this test checks the process default
//! right after the constructor.
//!
//! nextest gives this test its own process. No other test installs a provider
//! in that process, so the first assertion holds.
//!
//! Falsification: remove the `install_default_provider` call from
//! `Daemon::start_with_hostname` in `crates/lptr-daemon/src/lib.rs`. The
//! process default stays empty and the "must install a default" assertion
//! goes RED.

use rustls::NamedGroup;
use rustls::crypto::CryptoProvider;

/// The daemon constructor makes the LoopTier provider the process default.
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

    let installed = CryptoProvider::get_default().expect("the constructor must install a default");
    let ours = lptr_secure::crypto_provider();

    // `CryptoProvider::install_default` stores an `Arc` of its own, so the two
    // handles are never the same allocation. Compare what the two providers
    // offer instead.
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

    drop(daemon);
}
