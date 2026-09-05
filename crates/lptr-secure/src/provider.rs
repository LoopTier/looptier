//! The one crypto provider of the LoopTier TLS stack.
//!
//! LoopTier builds every TLS configuration from the provider that
//! [`crypto_provider`] returns. The daemon also installs that provider as the
//! process default through [`install_default_provider`].

use std::sync::{Arc, OnceLock};

use rustls::crypto::CryptoProvider;

/// The shared handle to the LoopTier provider.
static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();

/// Return the one LoopTier crypto provider.
///
/// The provider is `aws-lc-rs`. It carries the post-quantum hybrid key
/// exchange X25519MLKEM768. The first call builds the
/// provider. Every later call shares the same value with `Arc::clone`.
///
/// Build every TLS configuration with
/// `builder_with_provider(crypto_provider())`. A configuration built with
/// `ClientConfig::builder()` reads the process default instead, which the
/// workspace does not control.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::clone(PROVIDER.get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider())))
}

/// Install the LoopTier provider as the process default.
///
/// Call this before any transport starts. The call is idempotent: rustls
/// accepts one install per process, and a second install returns an error.
/// This function drops that error, so a second call does nothing.
///
/// EasyTier installs the `ring` provider for its own tunnels
/// (`easytier/src/tunnel/websocket.rs`, `init_crypto_provider`). That later
/// install returns the same error, and EasyTier drops it too. The process
/// default therefore stays the LoopTier provider.
pub fn install_default_provider() {
    let _ = CryptoProvider::install_default((*crypto_provider()).clone());
}
