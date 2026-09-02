//! Simulation tests for the candidate walk in dial_peer_by_id.
//!
//! Three scenarios for the walk order:
//! 1. Local succeeds first (overlay candidates are never tried).
//! 2. Local is dead, the overlay candidate succeeds.
//! 3. The first overlay candidate is dead, the walk skips to the next
//!    live one.
//!
//! One scenario for the walk budget: a candidate that never answers
//! must not hold the walk past `DIAL_WALK_DEADLINE`.

use lptr_daemon::Daemon;
use lptr_identity::DeviceId;
use lptr_transport::stack::{BoxFut, ConnResult, NetworkStack, OverlayPeer, StackState};
use lptr_trust::store::PeerRecord;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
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

/// A fake overlay stack that dials by connecting to a loopback TCP
/// listener and counts dial calls. The counter proves whether the
/// candidate walk reached this stack.
struct LoopbackStack {
    target_port: u16,
    dial_count: AtomicUsize,
}

impl LoopbackStack {
    fn new(target_port: u16) -> Self {
        Self {
            target_port,
            dial_count: AtomicUsize::new(0),
        }
    }

    fn dials(&self) -> usize {
        self.dial_count.load(Ordering::SeqCst)
    }
}

impl NetworkStack for LoopbackStack {
    fn state_sync(&self) -> StackState {
        StackState::Joined
    }
    fn self_addrs_sync(&self) -> Vec<IpAddr> {
        vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1))]
    }
    fn peers_sync(&self) -> Vec<OverlayPeer> {
        Vec::new()
    }
    fn dial(&self, _addr: &str, _port: u16) -> BoxFut<'_, ConnResult> {
        self.dial_count.fetch_add(1, Ordering::SeqCst);
        let port = self.target_port;
        Box::pin(async move {
            let tcp = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}"))
                .await
                .map_err(|e| lptr_transport::TransportError::Io {
                    context: "loopback dial".into(),
                    source: e,
                })?;
            Ok(Box::new(tcp) as Box<dyn lptr_transport::Connection>)
        })
    }
    fn listen(&self, _port: u16) -> BoxFut<'_, ConnResult> {
        Box::pin(async {
            Err(lptr_transport::TransportError::Io {
                context: "not implemented".into(),
                source: std::io::Error::other("stub"),
            })
        })
    }
    fn close(&self) -> BoxFut<'_, ()> {
        Box::pin(async {})
    }
}

/// A fake overlay stack whose dial always fails and counts dial calls.
/// The counter proves whether the candidate walk reached this stack.
struct DeadStack {
    dial_count: AtomicUsize,
}

impl DeadStack {
    fn new() -> Self {
        Self {
            dial_count: AtomicUsize::new(0),
        }
    }

    fn dials(&self) -> usize {
        self.dial_count.load(Ordering::SeqCst)
    }
}

impl NetworkStack for DeadStack {
    fn state_sync(&self) -> StackState {
        StackState::Joined
    }
    fn self_addrs_sync(&self) -> Vec<IpAddr> {
        Vec::new()
    }
    fn peers_sync(&self) -> Vec<OverlayPeer> {
        Vec::new()
    }
    fn dial(&self, _addr: &str, _port: u16) -> BoxFut<'_, ConnResult> {
        self.dial_count.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Err(lptr_transport::TransportError::Io {
                context: "dead".into(),
                source: std::io::Error::other("dead"),
            })
        })
    }
    fn listen(&self, _port: u16) -> BoxFut<'_, ConnResult> {
        Box::pin(async {
            Err(lptr_transport::TransportError::Io {
                context: "dead".into(),
                source: std::io::Error::other("dead"),
            })
        })
    }
    fn close(&self) -> BoxFut<'_, ()> {
        Box::pin(async {})
    }
}

/// A fake overlay stack whose dial never answers inside the walk
/// budget. The dial waits for the given time and then reports a
/// failure. A real EasyTier connect behaves the same way: the FFI
/// waits 30 seconds for a peer that is offline.
struct SlowStack {
    wait: std::time::Duration,
    dial_count: AtomicUsize,
}

impl SlowStack {
    fn new(wait: std::time::Duration) -> Self {
        Self {
            wait,
            dial_count: AtomicUsize::new(0),
        }
    }

    fn dials(&self) -> usize {
        self.dial_count.load(Ordering::SeqCst)
    }
}

impl NetworkStack for SlowStack {
    fn state_sync(&self) -> StackState {
        StackState::Joined
    }
    fn self_addrs_sync(&self) -> Vec<IpAddr> {
        Vec::new()
    }
    fn peers_sync(&self) -> Vec<OverlayPeer> {
        Vec::new()
    }
    fn dial(&self, _addr: &str, _port: u16) -> BoxFut<'_, ConnResult> {
        self.dial_count.fetch_add(1, Ordering::SeqCst);
        let wait = self.wait;
        Box::pin(async move {
            tokio::time::sleep(wait).await;
            Err(lptr_transport::TransportError::Io {
                context: "slow".into(),
                source: std::io::Error::other("no answer"),
            })
        })
    }
    fn listen(&self, _port: u16) -> BoxFut<'_, ConnResult> {
        Box::pin(async {
            Err(lptr_transport::TransportError::Io {
                context: "slow".into(),
                source: std::io::Error::other("stub"),
            })
        })
    }
    fn close(&self) -> BoxFut<'_, ()> {
        Box::pin(async {})
    }
}

/// Helper: set up a Daemon with peer B in the trust store and the
/// handshake materials ready. Returns (daemon, secret_b, id_b).
async fn setup_daemon_with_peer(
    tmp: &std::path::Path,
) -> (Arc<Daemon>, [u8; 32], [u8; 32], DeviceId) {
    let (secret_b, pub_b, id_b) = gen_keypair(51);
    let daemon = Arc::new(Daemon::start(tmp.to_path_buf()).unwrap());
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
    let secret_bytes = *daemon.identity().secret_key_bytes();
    let gate: Arc<dyn lptr_secure::XxGate> = Arc::new(DenyAll);
    let known: Arc<dyn lptr_secure::KnownKeys> = Arc::new(KnownAll);
    daemon.set_handshake_materials(0, secret_bytes, gate, known);
    (daemon, secret_b, secret_bytes, id_b)
}

/// Helper: spawn an IK responder on the given listener.
fn spawn_responder(
    listener: tokio::net::TcpListener,
    secret_b: [u8; 32],
    initiator_pub: [u8; 32],
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (_kind, preamble) = lptr_secure::handshake::read_preamble(&mut stream)
            .await
            .unwrap();
        let known = KnownKeySet(vec![initiator_pub]);
        lptr_secure::handshake::ik_respond(&mut stream, &secret_b, &preamble, &known)
            .await
            .unwrap();
    })
}

/// Scenario 1: Local succeeds first — overlay must not be dialed.
/// Scenario 2: Local dead, overlay succeeds.
/// Scenario 3: First overlay dead, walk skips to the next live one;
///   both stacks get exactly one dial.
///
/// Falsification: remove the Local candidate insertion -> scenario 1
/// returns NoAddress and the test fails.
#[tokio::test]
async fn local_wins_then_overlay() {
    let tmp = tempfile::TempDir::new().unwrap();
    let (daemon, secret_b, secret_bytes, id_b) = setup_daemon_with_peer(tmp.path()).await;
    let local_pub = *daemon.identity().public_key_bytes();

    // -- Scenario 1: Local wins; overlay is never dialed. --
    let listener1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port1 = listener1.local_addr().unwrap().port();
    if let Ok(mut cache) = daemon.discovery_cache().lock() {
        cache.insert(lptr_transport::DiscoveredPoint {
            device_id: id_b.clone(),
            addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            port: port1,
            target_capable: true,
            seen_at: Instant::now(),
        });
    }
    // Register an overlay stack with a dial counter — it must stay at 0.
    let overlay_for_s1 = Arc::new(LoopbackStack::new(0));
    assert!(
        daemon.insert_test_stack("overlay-s1".to_string(), Arc::clone(&overlay_for_s1) as _),
        "insert_test_stack must succeed"
    );
    if let Ok(reg) = daemon.network_registry().lock() {
        let mut hints = lptr_daemon::network::hints::HintStore::load(reg.data_dir());
        hints.put(&id_b.full(), "overlay-s1", "10.99.0.1", 47100, 2000, 500);
        let _ = hints.save();
    }

    let r1 = spawn_responder(listener1, secret_b, local_pub);
    let result1 = lptr_daemon::dial_peer_by_id(&daemon, &id_b, &secret_bytes).await;
    assert!(
        result1.is_ok(),
        "scenario 1: Local must succeed: {result1:?}"
    );
    assert_eq!(
        overlay_for_s1.dials(),
        0,
        "scenario 1: overlay must not be dialed when Local succeeds"
    );
    r1.abort();

    // Clean up session state for the next scenario.
    if let Ok(mut st) = daemon.sessions().lock() {
        st.remove(&id_b);
    }
    if let Ok(mut ch) = daemon.session_channels().lock() {
        ch.remove(&id_b);
    }

    // -- Scenario 2: Local dead, overlay succeeds. --
    // Remove the discovery cache entry (Local is dead).
    if let Ok(mut cache) = daemon.discovery_cache().lock() {
        cache.remove(&id_b);
    }

    // Bind a new listener for the overlay stack's dial target.
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port2 = listener2.local_addr().unwrap().port();

    // Register a fake overlay stack that dials to the loopback listener.
    let stack = Arc::new(LoopbackStack::new(port2));
    assert!(
        daemon.insert_test_stack("overlay-a".to_string(), Arc::clone(&stack) as _),
        "insert_test_stack must succeed"
    );

    // Insert a hint for the overlay profile.
    if let Ok(reg) = daemon.network_registry().lock() {
        let mut hints = lptr_daemon::network::hints::HintStore::load(reg.data_dir());
        hints.put(&id_b.full(), "overlay-a", "10.99.0.1", 47100, 2000, 500);
        let _ = hints.save();
    }

    let r2 = spawn_responder(listener2, secret_b, local_pub);
    let result2 = lptr_daemon::dial_peer_by_id(&daemon, &id_b, &secret_bytes).await;
    assert!(
        result2.is_ok(),
        "scenario 2: overlay must succeed when Local is dead: {result2:?}"
    );
    r2.abort();

    // Clean up.
    if let Ok(mut st) = daemon.sessions().lock() {
        st.remove(&id_b);
    }
    if let Ok(mut ch) = daemon.session_channels().lock() {
        ch.remove(&id_b);
    }

    // -- Scenario 3: First overlay dead, walk skips to the next. --
    // Register a dead stack with a dial counter for the first overlay profile.
    let dead = Arc::new(DeadStack::new());
    assert!(
        daemon.insert_test_stack("dead-overlay".to_string(), Arc::clone(&dead) as _),
        "insert_test_stack must succeed"
    );

    // Rebuild the hint file from scratch so the dial hint that
    // scenario 2 wrote (with a wall-clock profile_added_utc) does
    // not make overlay-a sort before dead-overlay. Use u64::MAX - 1
    // for dead-overlay so it always ranks first.
    if let Ok(reg) = daemon.network_registry().lock() {
        let mut hints = lptr_daemon::network::hints::HintStore::load(reg.data_dir());
        hints.put(
            &id_b.full(),
            "dead-overlay",
            "10.99.0.99",
            47100,
            3000,
            u64::MAX - 1,
        );
        // Re-insert overlay-a with a low profile_added_utc so it
        // sorts second.
        hints.put(&id_b.full(), "overlay-a", "10.99.0.1", 47100, 2000, 1);
        let _ = hints.save();
    }

    // Bind a new listener for the live overlay stack.
    let listener3 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port3 = listener3.local_addr().unwrap().port();
    // Update the live overlay stack to point to the new port.
    let live = Arc::new(LoopbackStack::new(port3));
    assert!(
        daemon.insert_test_stack("overlay-a".to_string(), Arc::clone(&live) as _),
        "insert_test_stack must succeed"
    );

    let r3 = spawn_responder(listener3, secret_b, local_pub);
    let result3 = lptr_daemon::dial_peer_by_id(&daemon, &id_b, &secret_bytes).await;
    assert!(
        result3.is_ok(),
        "scenario 3: walk must skip dead overlay to the next live one: {result3:?}"
    );
    assert_eq!(
        dead.dials(),
        1,
        "scenario 3: the dead stack must have been tried exactly once"
    );
    assert_eq!(
        live.dials(),
        1,
        "scenario 3: the live stack must have been tried exactly once"
    );
    r3.abort();
}

/// The walk stops at the budget.
///
/// The first overlay candidate never answers. The walk budget expires
/// while that dial is in flight. The walk must return the distinct
/// walk-timeout error and must not try the second candidate, even
/// though the second candidate is live.
///
/// Falsification: remove the `tokio::time::timeout` wrap around the
/// candidate walk in `dial_peer_by_id` -> the walk waits out the slow
/// candidate, dials the live one, and succeeds -> the walk-timeout
/// assertion fails.
#[tokio::test]
async fn walk_stops_at_the_budget() {
    let tmp = tempfile::TempDir::new().unwrap();
    let (daemon, secret_b, secret_bytes, id_b) = setup_daemon_with_peer(tmp.path()).await;
    let local_pub = *daemon.identity().public_key_bytes();

    // A one-second budget keeps the test short. Production keeps
    // DIAL_WALK_DEADLINE.
    let budget = std::time::Duration::from_secs(1);
    daemon.set_dial_walk_deadline(budget);

    // Candidate 1: an overlay stack whose dial needs far more than the
    // budget. It ranks first through the highest profile_added_utc.
    let slow = Arc::new(SlowStack::new(std::time::Duration::from_secs(10)));
    assert!(
        daemon.insert_test_stack("slow-overlay".to_string(), Arc::clone(&slow) as _),
        "insert_test_stack must succeed"
    );

    // Candidate 2: a live overlay stack. The walk must never reach it.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let live = Arc::new(LoopbackStack::new(port));
    assert!(
        daemon.insert_test_stack("live-overlay".to_string(), Arc::clone(&live) as _),
        "insert_test_stack must succeed"
    );

    if let Ok(reg) = daemon.network_registry().lock() {
        let mut hints = lptr_daemon::network::hints::HintStore::load(reg.data_dir());
        hints.put(
            &id_b.full(),
            "slow-overlay",
            "10.99.0.98",
            47100,
            3000,
            u64::MAX - 1,
        );
        hints.put(&id_b.full(), "live-overlay", "10.99.0.1", 47100, 2000, 1);
        let _ = hints.save();
    }

    // The responder proves the second candidate is live: without the
    // budget the walk reaches it and the dial succeeds.
    let responder = spawn_responder(listener, secret_b, local_pub);

    let start = Instant::now();
    let result = lptr_daemon::dial_peer_by_id(&daemon, &id_b, &secret_bytes).await;
    let elapsed = start.elapsed();
    responder.abort();

    match result {
        Err(lptr_daemon::DialError::WalkTimeout(secs)) => {
            assert_eq!(secs, budget.as_secs(), "the error must carry the budget");
        }
        other => panic!("the walk must stop at the budget, got: {other:?}"),
    }
    assert_eq!(
        slow.dials(),
        1,
        "the walk must have started the first candidate"
    );
    assert_eq!(
        live.dials(),
        0,
        "the walk must not try every candidate after the budget expires"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "the walk must end at the budget, not at the slow candidate, took {elapsed:?}"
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
