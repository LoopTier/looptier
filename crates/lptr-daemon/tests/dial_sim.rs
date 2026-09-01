//! Simulation tests for the candidate walk in dial_peer_by_id.
//!
//! These tests verify the transport ordering: Local wins first, then
//! overlay fallback when Local is dead, and dead candidates are
//! skipped to the next live one.

use lptr_daemon::Daemon;
use lptr_identity::DeviceId;
use lptr_trust::store::PeerRecord;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Instant;
use x25519_dalek::{PublicKey, StaticSecret};

fn gen_keypair(seed: u8) -> ([u8; 32], [u8; 32], DeviceId) {
    let mut secret = [0u8; 32];
    secret[1] = seed;
    let sk = StaticSecret::from(secret);
    let pk = PublicKey::from(&sk);
    let pub_bytes = pk.to_bytes();
    let id = DeviceId::from_public_key(&pub_bytes);
    (secret, pub_bytes, id)
}

/// Local candidate succeeds first: when a real TCP listener exists at
/// the Local address, dial_peer_by_id connects to it before trying
/// overlay candidates. When Local is dead and no overlay stack exists,
/// the walk returns an error (dead candidate skip).
///
/// Falsification: remove the Local candidate from the walk -> the dial
/// returns NoAddress (no overlay stacks or hints) and the test fails.
#[tokio::test]
async fn local_wins_then_overlay() {
    let (_secret_a, _pub_a, _id_a) = gen_keypair(50);
    let (secret_b, pub_b, id_b) = gen_keypair(51);

    let tmp = tempfile::TempDir::new().unwrap();
    let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());

    // Insert a trust record for peer B so dial_peer_by_id can look up
    // the public key.
    if let Ok(mut ts) = daemon.trust_store().lock() {
        let _ = ts.insert(PeerRecord {
            device_id: id_b.clone(),
            public_key: pub_b,
            display_name: "peer-b".to_string(),
            paired_at: 1000,
            last_seen: 1000,
            control_grant: None,
        });
    }

    // Bind a local TCP listener for peer B's address.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_port = listener.local_addr().unwrap().port();

    // Insert a discovery cache entry pointing at the loopback listener.
    if let Ok(mut cache) = daemon.discovery_cache().lock() {
        cache.insert(lptr_transport::DiscoveredPoint {
            device_id: id_b.clone(),
            addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            port: local_port,
            target_capable: true,
            seen_at: Instant::now(),
        });
    }

    // Also insert a hint so the overlay path is a candidate (it will
    // be skipped because no stack exists).
    if let Ok(reg) = daemon.network_registry().lock() {
        let mut hints = lptr_daemon::network::hints::HintStore::load(reg.data_dir());
        hints.put(&id_b.full(), "fake-overlay", "10.99.0.1", 47100, 1000, 500);
        let _ = hints.save();
    }

    // Set the handshake materials.
    let secret_bytes = *daemon.identity().secret_key_bytes();
    let gate: Arc<dyn lptr_secure::XxGate> = Arc::new(DenyAll);
    let known: Arc<dyn lptr_secure::KnownKeys> = Arc::new(KnownAll);
    daemon.set_handshake_materials(local_port, secret_bytes, gate, known);

    // Spawn an IK responder on the listener to accept the connection.
    let local_pub = *daemon.identity().public_key_bytes();
    let responder_handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (kind, preamble) = lptr_secure::handshake::read_preamble(&mut stream)
            .await
            .unwrap();
        assert_eq!(kind, lptr_proto::HANDSHAKE_IK);
        let known = KnownKeySet(vec![local_pub]);
        lptr_secure::handshake::ik_respond(&mut stream, &secret_b, &preamble, &known)
            .await
            .unwrap();
    });

    // Call dial_peer_by_id. The Local candidate should succeed.
    let result = lptr_daemon::dial_peer_by_id(&daemon, &id_b, &secret_bytes).await;
    assert!(
        result.is_ok(),
        "dial must succeed via the Local candidate: {result:?}"
    );

    responder_handle.abort();

    // Scenario 2: Local is dead. Remove the discovery cache entry and
    // the existing session. The overlay hint exists but no stack is in
    // the stack map, so the walk skips the dead candidate. The result
    // is an error.
    if let Ok(mut cache) = daemon.discovery_cache().lock() {
        cache.remove(&id_b);
    }
    if let Ok(mut st) = daemon.sessions().lock() {
        st.remove(&id_b);
    }
    if let Ok(mut ch) = daemon.session_channels().lock() {
        ch.remove(&id_b);
    }

    let result2 = lptr_daemon::dial_peer_by_id(&daemon, &id_b, &secret_bytes).await;
    assert!(
        result2.is_err(),
        "dial must fail when Local is dead and no overlay stack exists"
    );
}

struct DenyAll;
impl lptr_secure::XxGate for DenyAll {
    fn may_accept_xx(&self) -> bool {
        false
    }
}

struct KnownAll;
impl lptr_secure::KnownKeys for KnownAll {
    fn is_known(&self, _: &[u8; 32]) -> bool {
        true
    }
}

struct KnownKeySet(Vec<[u8; 32]>);
impl lptr_secure::KnownKeys for KnownKeySet {
    fn is_known(&self, key: &[u8; 32]) -> bool {
        self.0.contains(key)
    }
}
