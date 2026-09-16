//! The TLS configuration of the LoopTier channel.
//!
//! Both ends run TLS 1.3 with raw public keys (RFC 7250) in both directions.
//! The rules are fixed: one protocol version, one application protocol, one
//! signature scheme, no resumption, no early data, and no server name
//! indication.
//!
//! Every configuration builds on the one LoopTier crypto provider. A
//! configuration that reads the process default is not allowed here, because
//! another library can install its own default.

use std::sync::Arc;

use lptr_identity::DeviceSigner;
use lptr_proto::DialKind;
use rustls::client::{AlwaysResolvesClientRawPublicKeys, Resumption};
use rustls::pki_types::ServerName;
use rustls::server::{ClientHello, NoServerSessionStorage, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::version::TLS13;
use rustls::{ClientConfig, ServerConfig};

use crate::SecureError;
use crate::crypto_provider;
use crate::signer_key::certified_key;
use crate::verifier::{ClientPolicy, LinkGate, PeerVerifier, TrustLookup};

/// The application protocol name of the TLS channel.
///
/// Both ends require it. A listener that reads another name, or no name at
/// all, refuses the connection.
///
/// The name holds the number 2 of the release that introduced it. It is a
/// fixed string of the TLS handshake, and it does not follow the protocol
/// version of the preamble.
pub const ALPN_V2: &[u8] = b"lptr/2";

/// Check the application protocol that the peer selected.
///
/// The dialer calls this right after the handshake, before it sends any
/// application byte. `rustls` requires a selection for QUIC only. Over TCP a
/// listener that selects no protocol still completes the handshake. On an
/// error the dialer drops the stream and closes the connection.
///
/// Call the function on the `rustls` connection of the stream. A
/// `ClientConnection` reference reaches the state through its `Deref` chain.
pub fn require_alpn_v2(state: &rustls::CommonState) -> Result<(), SecureError> {
    if state.alpn_protocol() == Some(ALPN_V2) {
        Ok(())
    } else {
        Err(SecureError::AlpnMismatch)
    }
}

/// The fixed label that the dialer passes as the TLS server name.
///
/// Server name indication is off, so the label never leaves the process. The
/// peer verifier ignores it. The Device ID of the raw public key is the
/// identity of the peer.
pub const SERVER_NAME_LABEL: &str = "lptr";

/// Build the server name that the dialer passes to the TLS client.
///
/// The label is a compile-time constant, so the call succeeds. The signature
/// still carries the result, because the name type has no constant
/// constructor and this crate raises no panic.
pub fn server_name() -> Result<ServerName<'static>, SecureError> {
    ServerName::try_from(SERVER_NAME_LABEL).map_err(|_| SecureError::TlsConfig {
        detail: "the fixed server name is not a valid DNS name".to_string(),
    })
}

/// Build the TLS configuration of the dialer.
///
/// The dialer presents its own raw public key and checks the key of the
/// listener with `policy`. After the handshake the dialer must call
/// [`require_alpn_v2`] on the connection.
pub fn client_config(
    signer: Arc<dyn DeviceSigner>,
    policy: ClientPolicy,
) -> Result<Arc<ClientConfig>, SecureError> {
    let key = certified_key(signer);
    let mut config = ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&TLS13])
        .map_err(config_error)?
        .dangerous()
        .with_custom_certificate_verifier(PeerVerifier::client(policy))
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(key)));

    config.alpn_protocols = vec![ALPN_V2.to_vec()];
    // Every connection signs anew. No ticket, no session state, no early data.
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    // The peer identity is the raw public key, so the name says nothing.
    config.enable_sni = false;
    Ok(Arc::new(config))
}

/// Build the TLS configuration of the listener for one dial intent.
///
/// The listener requires a client key. The verifier of `intent` checks that
/// key: a linked dial needs a record in the trust store, and a link dial
/// needs an open link gate. The listener presents its own raw public key
/// only to a dialer that offers [`ALPN_V2`].
pub fn server_config(
    signer: Arc<dyn DeviceSigner>,
    trust: Arc<dyn TrustLookup>,
    gate: Arc<dyn LinkGate>,
    intent: DialKind,
) -> Result<Arc<ServerConfig>, SecureError> {
    server_config_with_key(certified_key(signer), trust, gate, intent)
}

/// Build the listener configuration of one intent over a ready key.
///
/// [`ServerConfigs`] builds one key and passes it to both intents.
fn server_config_with_key(
    key: Arc<CertifiedKey>,
    trust: Arc<dyn TrustLookup>,
    gate: Arc<dyn LinkGate>,
    intent: DialKind,
) -> Result<Arc<ServerConfig>, SecureError> {
    let mut config = ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&TLS13])
        .map_err(config_error)?
        .with_client_cert_verifier(PeerVerifier::server(intent, trust, gate))
        .with_cert_resolver(Arc::new(AlpnGatedResolver::new(key)));

    config.alpn_protocols = vec![ALPN_V2.to_vec()];
    // Store no session, send no ticket, and accept no early data.
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
}

/// The listener configurations of one service, one for each dial intent.
///
/// The service builds this value once at start. The listener reads the dial
/// intent from the preamble and selects the configuration of that intent.
/// Both configurations share the crypto provider and the raw public key of
/// the service. Only the peer policy differs.
#[derive(Debug)]
pub struct ServerConfigs {
    /// The configuration of a linked dial.
    linked: Arc<ServerConfig>,
    /// The configuration of a link dial.
    link: Arc<ServerConfig>,
}

impl ServerConfigs {
    /// Build both listener configurations from one identity and one policy.
    pub fn new(
        signer: Arc<dyn DeviceSigner>,
        trust: Arc<dyn TrustLookup>,
        gate: Arc<dyn LinkGate>,
    ) -> Result<Self, SecureError> {
        let key = certified_key(signer);
        Ok(Self {
            linked: server_config_with_key(
                Arc::clone(&key),
                Arc::clone(&trust),
                Arc::clone(&gate),
                DialKind::Linked,
            )?,
            link: server_config_with_key(key, trust, gate, DialKind::Link)?,
        })
    }

    /// Return the configuration that serves the given dial intent.
    pub fn of(&self, intent: DialKind) -> Arc<ServerConfig> {
        match intent {
            DialKind::Linked => Arc::clone(&self.linked),
            DialKind::Link => Arc::clone(&self.link),
        }
    }
}

/// Turn a `rustls` builder failure into a channel error.
fn config_error(error: rustls::Error) -> SecureError {
    SecureError::TlsConfig {
        detail: error.to_string(),
    }
}

/// A server key resolver that answers only an application protocol list.
///
/// `rustls` resolves the key before it matches the application protocol list.
/// This hook cannot see the outcome of the match. It closes the one hole that
/// `rustls` leaves: a ClientHello without the extension. Such a ClientHello
/// gets no key, and `rustls` ends the handshake with the `access_denied`
/// alert.
///
/// A list without [`ALPN_V2`] never reaches the certificate message. The
/// listener configures one protocol name. `rustls` then ends the handshake
/// with the `no_application_protocol` alert. It sends that alert with the
/// encrypted extensions, which come before the certificate.
#[derive(Debug)]
pub struct AlpnGatedResolver {
    /// The raw public key of this service.
    key: Arc<CertifiedKey>,
}

impl AlpnGatedResolver {
    /// Wrap the raw public key of the service.
    pub fn new(key: Arc<CertifiedKey>) -> Self {
        Self { key }
    }
}

impl ResolvesServerCert for AlpnGatedResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // The ClientHello must carry an application protocol list. The
        // content of the list is the business of the `rustls` match.
        let _offered = client_hello.alpn()?;
        Some(Arc::clone(&self.key))
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use lptr_identity::SoftwareSigner;

    use super::*;
    use crate::verifier::{TrustLookup, TrustState};

    /// A trust store that knows no key.
    struct EmptyTrust;

    impl TrustLookup for EmptyTrust {
        fn lookup(&self, _spki_der: &[u8]) -> TrustState {
            TrustState::Unknown
        }
    }

    /// A link gate that stays closed.
    struct ClosedGate;

    impl LinkGate for ClosedGate {
        fn may_link_now(&self) -> bool {
            false
        }
    }

    /// The fixed label parses into a server name.
    #[test]
    fn server_name_is_the_fixed_label() {
        let name = server_name().expect("the fixed label must parse");
        assert_eq!(name.to_str(), SERVER_NAME_LABEL);
    }

    /// The dialer configuration holds the fixed rules.
    #[test]
    fn client_config_rules() {
        let signer = Arc::new(SoftwareSigner::generate().expect("generate must succeed"));
        let config =
            client_config(signer, ClientPolicy::Learn).expect("the configuration must build");

        assert_eq!(config.alpn_protocols, vec![ALPN_V2.to_vec()]);
        assert!(!config.enable_early_data, "early data must be off");
        assert!(!config.enable_sni, "server name indication must be off");
    }

    /// The listener configuration holds the fixed rules.
    #[test]
    fn server_config_rules() {
        let signer = Arc::new(SoftwareSigner::generate().expect("generate must succeed"));
        let config = server_config(
            signer,
            Arc::new(EmptyTrust),
            Arc::new(ClosedGate),
            DialKind::Linked,
        )
        .expect("the configuration must build");

        assert_eq!(config.alpn_protocols, vec![ALPN_V2.to_vec()]);
        assert_eq!(config.send_tls13_tickets, 0, "no ticket may leave");
        assert_eq!(config.max_early_data_size, 0, "early data must be off");
    }

    /// The service holds one configuration for each dial intent.
    ///
    /// Both configurations carry the fixed rules, and they are two values.
    #[test]
    fn server_configs_hold_one_per_intent() {
        let signer = Arc::new(SoftwareSigner::generate().expect("generate must succeed"));
        let configs = ServerConfigs::new(signer, Arc::new(EmptyTrust), Arc::new(ClosedGate))
            .expect("both configurations must build");

        let linked = configs.of(DialKind::Linked);
        let link = configs.of(DialKind::Link);
        assert!(
            !Arc::ptr_eq(&linked, &link),
            "each intent must have its own configuration"
        );
        for config in [&linked, &link] {
            assert_eq!(config.alpn_protocols, vec![ALPN_V2.to_vec()]);
            assert_eq!(config.send_tls13_tickets, 0, "no ticket may leave");
        }
    }
}
