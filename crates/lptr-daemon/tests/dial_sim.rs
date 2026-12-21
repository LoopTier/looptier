//! Simulation tests for the candidate walk in dial_peer_by_id.
//!
//! Three scenarios for the walk order:
//! 1. Local succeeds first (overlay candidates are never tried).
//! 2. Local is dead, the overlay candidate succeeds.
//! 3. The first overlay candidate is dead, the walk skips to the next
//!    live one.
//!
//! One scenario for the walk budget: a candidate that never answers
//! must not hold the walk past `DIAL_WALK_DEADLINE`. The same budget
//! ends the walk of a named network with the no-path error.
//!
//! Two scenarios for a stalled peer read: the budget covers the read,
//! and the walk takes the peer list of another profile meanwhile. One
//! scenario for a silent listener: the budget covers the handshake of a
//! hint candidate.

mod common;

use common::{Party, accept_as, seed_trust};
use lptr_daemon::Daemon;
use lptr_identity::{DeviceId, SpkiDer};
use lptr_transport::stack::{
    AcceptResult, BoxFut, ConnResult, NetworkStack, OverlayPeer, StackState,
};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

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
    fn listen(&self, _port: u16) -> BoxFut<'_, AcceptResult> {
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
    fn listen(&self, _port: u16) -> BoxFut<'_, AcceptResult> {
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
    fn listen(&self, _port: u16) -> BoxFut<'_, AcceptResult> {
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
/// handshake materials ready. Returns the daemon, the peer, and its ID.
async fn setup_daemon_with_peer(tmp: &std::path::Path) -> (Arc<Daemon>, Arc<Party>, DeviceId) {
    let peer = Arc::new(Party::new());
    let id_b = peer.device_id();
    let daemon = Arc::new(Daemon::start(tmp.to_path_buf()).unwrap());
    seed_trust(daemon.trust_store(), peer.record("peer-b"));
    (daemon, peer, id_b)
}

/// Helper: accept one connection on the listener as the peer.
///
/// The listener admits the key of the daemon and holds the connection open
/// until the test aborts the task. A listener that closes at once would look
/// like a refusal to the dialer.
fn spawn_responder(
    listener: tokio::net::TcpListener,
    peer: Arc<Party>,
    known: Vec<SpkiDer>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let held = accept_as(stream, &peer, known, false).await;
        assert!(held.is_ok(), "the responder handshake must complete");
        // Hold the connection so the dialer sees no refusal.
        std::future::pending::<()>().await;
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
    let (daemon, peer, id_b) = setup_daemon_with_peer(tmp.path()).await;
    let local_key = daemon.identity().public_key().clone();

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

    let r1 = spawn_responder(listener1, Arc::clone(&peer), vec![local_key.clone()]);
    let result1 = lptr_daemon::dial_peer_by_id(&daemon, &id_b).await;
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

    let r2 = spawn_responder(listener2, Arc::clone(&peer), vec![local_key.clone()]);
    let result2 = lptr_daemon::dial_peer_by_id(&daemon, &id_b).await;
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

    let r3 = spawn_responder(listener3, Arc::clone(&peer), vec![local_key.clone()]);
    let result3 = lptr_daemon::dial_peer_by_id(&daemon, &id_b).await;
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
    let (daemon, peer, id_b) = setup_daemon_with_peer(tmp.path()).await;
    let local_key = daemon.identity().public_key().clone();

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
    let responder = spawn_responder(listener, Arc::clone(&peer), vec![local_key.clone()]);

    let start = Instant::now();
    let result = lptr_daemon::dial_peer_by_id(&daemon, &id_b).await;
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

/// The walk of a named network stops at the budget with no path.
///
/// The named overlay holds one candidate that never answers. A second
/// overlay holds a live candidate. The budget expires while the slow
/// dial is in flight. The walk must name the network and list the other
/// overlay, and it must never dial that overlay.
///
/// Falsification: map the expiry of a named walk to the walk-timeout
/// error in `dial_session_on`. The error match then goes RED.
#[tokio::test]
async fn named_walk_stops_at_the_budget_with_no_path() {
    let tmp = tempfile::TempDir::new().unwrap();
    let (daemon, peer, id_b) = setup_daemon_with_peer(tmp.path()).await;
    let local_key = daemon.identity().public_key().clone();
    let budget = std::time::Duration::from_secs(1);
    daemon.set_dial_walk_deadline(budget);

    let slow = Arc::new(SlowStack::new(std::time::Duration::from_secs(10)));
    assert!(
        daemon.insert_test_stack("slow-overlay".to_string(), Arc::clone(&slow) as _),
        "insert_test_stack must succeed"
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let live = Arc::new(LoopbackStack::new(port));
    assert!(
        daemon.insert_test_stack("live-overlay".to_string(), Arc::clone(&live) as _),
        "insert_test_stack must succeed"
    );
    if let Ok(reg) = daemon.network_registry().lock() {
        let mut hints = lptr_daemon::network::hints::HintStore::load(reg.data_dir());
        hints.put(&id_b.full(), "slow-overlay", "10.99.0.98", 47100, 3000, 2);
        hints.put(&id_b.full(), "live-overlay", "10.99.0.1", 47100, 2000, 1);
        let _ = hints.save();
    }
    let responder = spawn_responder(listener, Arc::clone(&peer), vec![local_key]);

    let wanted = lptr_daemon::PathNetwork::Profile("slow-overlay".to_string());
    let start = Instant::now();
    let result = lptr_daemon::dial_session_on(&daemon, &id_b, Some(&wanted)).await;
    let elapsed = start.elapsed();
    responder.abort();

    match result {
        Err(lptr_daemon::DialError::NoPathOnNetwork { network, available }) => {
            assert_eq!(network, "slow-overlay", "the error must name the network");
            assert_eq!(
                available,
                vec!["live-overlay".to_string()],
                "the error must list the other network"
            );
        }
        other => panic!("the named walk must end with no path, got: {other:?}"),
    }
    assert_eq!(slow.dials(), 1, "the walk must start the named candidate");
    assert_eq!(live.dials(), 0, "the walk must never dial another network");
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "the walk must end at the budget, took {elapsed:?}"
    );
}

/// A fake overlay stack whose peer read stalls until the test releases
/// it, or for ten seconds at most. The read then lists one node. The
/// dial of the node always fails.
struct StallStack {
    released: std::sync::atomic::AtomicBool,
    reads: AtomicUsize,
}

impl StallStack {
    fn new() -> Self {
        Self {
            released: std::sync::atomic::AtomicBool::new(false),
            reads: AtomicUsize::new(0),
        }
    }

    /// End the stalled read, so that its blocking thread ends.
    fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
    }

    /// Wait up to two seconds for the first peer read.
    async fn wait_for_read(&self) -> usize {
        let end = Instant::now() + std::time::Duration::from_secs(2);
        while self.reads.load(Ordering::SeqCst) == 0 && Instant::now() < end {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        self.reads.load(Ordering::SeqCst)
    }
}

impl NetworkStack for StallStack {
    fn state_sync(&self) -> StackState {
        StackState::Joined
    }
    fn self_addrs_sync(&self) -> Vec<IpAddr> {
        Vec::new()
    }
    fn peers_sync(&self) -> Vec<OverlayPeer> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let end = Instant::now() + std::time::Duration::from_secs(10);
        while !self.released.load(Ordering::SeqCst) && Instant::now() < end {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        vec![node("10.99.0.66")]
    }
    fn dial(&self, _addr: &str, _port: u16) -> BoxFut<'_, ConnResult> {
        Box::pin(async {
            Err(lptr_transport::TransportError::Io {
                context: "stall".into(),
                source: std::io::Error::other("no answer"),
            })
        })
    }
    fn listen(&self, _port: u16) -> BoxFut<'_, AcceptResult> {
        Box::pin(std::future::pending())
    }
    fn close(&self) -> BoxFut<'_, ()> {
        Box::pin(async {})
    }
}

/// A fake overlay stack whose peer list names one node. The dial of
/// the node connects to a loopback listener.
///
/// With `wait_for`, the peer read first waits until the walk dialed the
/// node of that other stack. The wait takes five seconds at most. The
/// walk then reads the two lists in a fixed order.
struct ListedStack {
    inner: LoopbackStack,
    address: &'static str,
    wait_for: Option<Arc<ListedStack>>,
}

impl NetworkStack for ListedStack {
    fn state_sync(&self) -> StackState {
        StackState::Joined
    }
    fn self_addrs_sync(&self) -> Vec<IpAddr> {
        self.inner.self_addrs_sync()
    }
    fn peers_sync(&self) -> Vec<OverlayPeer> {
        if let Some(first) = &self.wait_for {
            let end = Instant::now() + std::time::Duration::from_secs(5);
            while first.inner.dials() == 0 && Instant::now() < end {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        vec![node(self.address)]
    }
    fn dial(&self, addr: &str, port: u16) -> BoxFut<'_, ConnResult> {
        self.inner.dial(addr, port)
    }
    fn listen(&self, port: u16) -> BoxFut<'_, AcceptResult> {
        self.inner.listen(port)
    }
    fn close(&self) -> BoxFut<'_, ()> {
        Box::pin(async {})
    }
}

/// One online node of a peer list.
fn node(address: &str) -> OverlayPeer {
    OverlayPeer {
        name: format!("node-{address}"),
        address: address.to_string(),
        presence: "online".to_string(),
        path: None,
        relay: None,
        latency_ms: None,
    }
}

/// Write enabled EasyTier profiles with fixed add times into the
/// registry file, before the daemon starts.
fn write_profiles(data_dir: &std::path::Path, profiles: &[(&str, u64)]) {
    let typed: Vec<(&str, &str, u64)> = profiles
        .iter()
        .map(|(id, added_utc)| (*id, "easytier", *added_utc))
        .collect();
    write_typed_profiles(data_dir, &typed);
}

/// Write enabled profiles with fixed types and add times into the
/// registry file, before the daemon starts. Each entry is the ID, the
/// type name, and the add time.
fn write_typed_profiles(data_dir: &std::path::Path, profiles: &[(&str, &str, u64)]) {
    let profiles: Vec<serde_json::Value> = profiles
        .iter()
        .map(|(id, kind, added_utc)| {
            serde_json::json!({
                "id": id,
                "type": kind,
                "display_name": format!("net-{id}"),
                "origin": "configured",
                "enabled": true,
                "added_utc": added_utc,
            })
        })
        .collect();
    let file = serde_json::json!({ "v": 1, "profiles": profiles });
    std::fs::write(data_dir.join("networks.json"), file.to_string()).unwrap();
}

/// A peer read that stalls past the budget does not hold the dial.
///
/// One running profile without a hint has a peer read that stalls for
/// ten seconds. The budget is one second, and no other candidate
/// exists. The dial must end at the budget with the walk-timeout error
/// that names the budget. The read must have started, so the stall was
/// part of the walk.
///
/// Falsification: start the deadline of `dial_session_on` after every
/// peer read ended. The dial then waits out the stall, and the elapsed
/// and the error assertions go RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_peer_read_ends_the_dial_at_the_budget() {
    let tmp = tempfile::TempDir::new().unwrap();
    write_profiles(tmp.path(), &[("stall-net", 100)]);
    let (daemon, _peer, id_b) = setup_daemon_with_peer(tmp.path()).await;
    let budget = std::time::Duration::from_secs(1);
    daemon.set_dial_walk_deadline(budget);
    let stall = Arc::new(StallStack::new());
    assert!(daemon.insert_test_stack("stall-net".to_string(), Arc::clone(&stall) as _));

    let start = Instant::now();
    let result = lptr_daemon::dial_peer_by_id(&daemon, &id_b).await;
    let elapsed = start.elapsed();
    let reads = stall.wait_for_read().await;
    stall.release();

    match result {
        Err(error @ lptr_daemon::DialError::WalkTimeout(_)) => {
            assert_eq!(
                error.to_string(),
                "no candidate answered within 1 seconds",
                "the error must name the budget"
            );
        }
        other => panic!("the dial must stop at the budget, got: {other:?}"),
    }
    assert_eq!(reads, 1, "the walk must have started the peer read");
    assert!(
        elapsed < budget + std::time::Duration::from_millis(500),
        "the dial must end at the budget, not at the stalled read, took {elapsed:?}"
    );
}

/// A stalled peer read of one profile leaves the peer list of the other
/// profile to the walk.
///
/// Two running profiles have no hint of the peer. The later-added one
/// ranks first, and its peer read stalls for ten seconds. The other one
/// lists the peer at a live loopback listener. The dial must succeed
/// through the second profile inside the budget, and the new hint must
/// name that profile.
///
/// Falsification: start the deadline of `dial_session_on` after every
/// peer read ended. The dial then waits out the stall, and the elapsed
/// assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_peer_read_leaves_the_other_profile_to_the_walk() {
    let tmp = tempfile::TempDir::new().unwrap();
    write_profiles(tmp.path(), &[("stall-net", 300), ("live-net", 100)]);
    let (daemon, peer, id_b) = setup_daemon_with_peer(tmp.path()).await;
    let local_key = daemon.identity().public_key().clone();
    let budget = std::time::Duration::from_secs(3);
    daemon.set_dial_walk_deadline(budget);
    let stall = Arc::new(StallStack::new());
    assert!(daemon.insert_test_stack("stall-net".to_string(), Arc::clone(&stall) as _));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let live = Arc::new(ListedStack {
        inner: LoopbackStack::new(port),
        address: "10.99.0.1",
        wait_for: None,
    });
    assert!(daemon.insert_test_stack("live-net".to_string(), Arc::clone(&live) as _));
    let responder = spawn_responder(listener, Arc::clone(&peer), vec![local_key]);

    let start = Instant::now();
    let result = lptr_daemon::dial_peer_by_id(&daemon, &id_b).await;
    let elapsed = start.elapsed();
    let reads = stall.wait_for_read().await;
    stall.release();
    responder.abort();

    assert!(result.is_ok(), "the dial must succeed: {:?}", result.err());
    assert_eq!(reads, 1, "the walk must have started the stalled read");
    assert_eq!(live.inner.dials(), 1, "the walk dials the listed node once");
    assert!(
        elapsed < budget,
        "the dial must not wait for the stalled read, took {elapsed:?}"
    );
    let reg = daemon.network_registry().lock().unwrap();
    let hints = lptr_daemon::network::hints::HintStore::load(reg.data_dir());
    let profiles: Vec<&str> = hints
        .hints_for_device(&id_b.full())
        .into_iter()
        .map(|(profile, _)| profile)
        .collect();
    assert_eq!(
        profiles,
        ["live-net"],
        "the path runs through the second profile"
    );
}

/// A fake overlay stack whose dial connects to a loopback listener
/// after a wait, and counts dial calls.
struct LateStack {
    wait: std::time::Duration,
    target_port: u16,
    dial_count: AtomicUsize,
}

impl NetworkStack for LateStack {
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
        let (wait, port) = (self.wait, self.target_port);
        Box::pin(async move {
            tokio::time::sleep(wait).await;
            let tcp = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}"))
                .await
                .map_err(|e| lptr_transport::TransportError::Io {
                    context: "late dial".into(),
                    source: e,
                })?;
            Ok(Box::new(tcp) as Box<dyn lptr_transport::Connection>)
        })
    }
    fn listen(&self, _port: u16) -> BoxFut<'_, AcceptResult> {
        Box::pin(std::future::pending())
    }
    fn close(&self) -> BoxFut<'_, ()> {
        Box::pin(async {})
    }
}

/// The handshake of a hint candidate ends at the budget of the walk.
///
/// The only candidate is a hint whose dial connects after 700 ms of a
/// one-second budget. The listener accepts the TCP connection and
/// sends no TLS byte. The dial must end within the budget plus 500 ms.
/// Without a network it gives the walk-timeout error. With the network
/// of the hint it gives the no-path error that names the network.
///
/// Falsification: drop the `timeout_at` around the handshake of a raw
/// candidate in `dial_session_on`. The handshake then waits out its own
/// ten-second bound, and the error and the elapsed assertions go RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_listener_ends_the_handshake_at_the_budget() {
    let tmp = tempfile::TempDir::new().unwrap();
    let (daemon, _peer, id_b) = setup_daemon_with_peer(tmp.path()).await;
    let budget = std::time::Duration::from_secs(1);
    daemon.set_dial_walk_deadline(budget);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // The listener holds every connection open and writes nothing.
    let silent = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    let late = Arc::new(LateStack {
        wait: std::time::Duration::from_millis(700),
        target_port: port,
        dial_count: AtomicUsize::new(0),
    });
    assert!(daemon.insert_test_stack("silent-overlay".to_string(), Arc::clone(&late) as _));
    if let Ok(reg) = daemon.network_registry().lock() {
        let mut hints = lptr_daemon::network::hints::HintStore::load(reg.data_dir());
        hints.put(&id_b.full(), "silent-overlay", "10.99.0.5", 47100, 3000, 1);
        hints.save().unwrap();
    }
    let limit = budget + std::time::Duration::from_millis(500);

    let start = Instant::now();
    let result = lptr_daemon::dial_peer_by_id(&daemon, &id_b).await;
    let elapsed = start.elapsed();
    match result {
        Err(lptr_daemon::DialError::WalkTimeout(secs)) => {
            assert_eq!(secs, budget.as_secs(), "the error must carry the budget");
        }
        other => panic!("the handshake must stop at the budget, got: {other:?}"),
    }
    assert!(
        elapsed < limit,
        "the dial must end at the budget, took {elapsed:?}"
    );

    let wanted = lptr_daemon::PathNetwork::Profile("silent-overlay".to_string());
    let start = Instant::now();
    let result = lptr_daemon::dial_session_on(&daemon, &id_b, Some(&wanted)).await;
    let elapsed = start.elapsed();
    silent.abort();
    match result {
        Err(lptr_daemon::DialError::NoPathOnNetwork { network, available }) => {
            assert_eq!(network, "silent-overlay", "the error must name the network");
            assert!(available.is_empty(), "no other network: {available:?}");
        }
        other => panic!("the named handshake must end with no path, got: {other:?}"),
    }
    assert!(
        elapsed < limit,
        "the named dial must end at the budget, took {elapsed:?}"
    );
    assert_eq!(
        late.dial_count.load(Ordering::SeqCst),
        2,
        "each dial reaches the hint"
    );
}

/// Save a peer file of `peer` in the Tailcat profile `profile_id` of the
/// data folder `data_dir`.
#[cfg(feature = "net-tailcat")]
fn save_tailcat_peer(data_dir: &std::path::Path, profile_id: &str, peer: &DeviceId) {
    let token = lptr_transport::tailcat::test_token(1, &serde_json::json!([]))
        .expect("the library makes the token");
    let (own_key, _) = lptr_transport::tailcat::new_keys().expect("the library makes a key");
    let file =
        lptr_daemon::network::tailcat::peer_path(&data_dir.join("net").join(profile_id), peer);
    std::fs::create_dir_all(file.parent().expect("a peer file has a folder")).unwrap();
    let text = serde_json::json!({
        "v": 1,
        "peer_token": token.as_str(),
        "peer_client_key": lptr_daemon::network::tailcat::client_key_text(&[9u8; 32]),
        "own_client_key": own_key.as_str(),
    });
    std::fs::write(&file, text.to_string()).unwrap();
}

/// One Tailcat attempt ends at 15 s, and the walk goes on.
///
/// The Tailcat profile holds the token of the peer, and its node never
/// answers within 60 s. An older EasyTier profile holds a hint of the
/// peer. The walk budget is the default. The walk dials the node once,
/// gives it up at 15 s, and then dials the hint. The hint fails, so the
/// dial ends with no address at 15 s.
///
/// The clock of the test runtime is paused. No candidate does real
/// input or output.
///
/// Falsification: let the Tailcat attempt in `dial_session_on` run with
/// no bound. The walk then ends at the budget, the hint gets no dial,
/// and the error assertion goes RED.
#[cfg(feature = "net-tailcat")]
#[tokio::test(start_paused = true)]
async fn a_tailcat_attempt_ends_at_its_bound_and_the_walk_goes_on() {
    let tmp = tempfile::TempDir::new().unwrap();
    let (cat, hinted) = ("tailcat-00112233445566e1", "easytier-00112233445566e2");
    write_typed_profiles(
        tmp.path(),
        &[(hinted, "easytier", 100), (cat, "tailcat", 200)],
    );
    let (daemon, _peer, id_b) = setup_daemon_with_peer(tmp.path()).await;
    save_tailcat_peer(tmp.path(), cat, &id_b);
    let node = Arc::new(SlowStack::new(std::time::Duration::from_secs(60)));
    assert!(daemon.insert_test_stack(cat.to_string(), Arc::clone(&node) as _));
    let after = Arc::new(DeadStack::new());
    assert!(daemon.insert_test_stack(hinted.to_string(), Arc::clone(&after) as _));
    let mut hints = lptr_daemon::network::hints::HintStore::load(tmp.path());
    hints.put(&id_b.full(), hinted, "10.99.0.2", 47100, 1000, 100);
    hints.save().unwrap();

    let start = tokio::time::Instant::now();
    let result = lptr_daemon::dial_peer_by_id(&daemon, &id_b).await;
    let elapsed = start.elapsed();

    assert!(
        matches!(result, Err(lptr_daemon::DialError::NoAddress)),
        "the walk tries every candidate: {:?}",
        result.err()
    );
    assert_eq!(node.dials(), 1, "the walk dials the Tailcat node once");
    assert_eq!(after.dials(), 1, "the walk goes on with the hint");
    assert!(
        elapsed >= std::time::Duration::from_secs(15)
            && elapsed < std::time::Duration::from_secs(16),
        "the attempt ends at 15 s, took {elapsed:?}"
    );
    assert!(
        elapsed < daemon.dial_walk_deadline(),
        "the bound stands inside the walk budget"
    );
}

/// A Tailcat node with another Device behind it gives no Session.
///
/// The Tailcat profile holds the token of peer B. The node admits the
/// own tunnel key, so the dial of the node passes. The far end of the
/// tunnel is Point C, with another Device ID. The handshake pins the key
/// of B, so it fails. No Session starts with B or with C, and the walk
/// ends with no address.
///
/// Falsification: let the Tailcat attempt in `dial_session_on` take the
/// raw connection. The handshake then runs in the step after the walk.
/// The dial then gives the handshake error, and the error assertion goes
/// RED.
#[cfg(feature = "net-tailcat")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tailcat_node_of_another_device_gives_no_session() {
    let tmp = tempfile::TempDir::new().unwrap();
    let cat = "tailcat-00112233445566e3";
    write_typed_profiles(tmp.path(), &[(cat, "tailcat", 100)]);
    let (daemon, _peer, id_b) = setup_daemon_with_peer(tmp.path()).await;
    save_tailcat_peer(tmp.path(), cat, &id_b);
    let local_key = daemon.identity().public_key().clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node = Arc::new(LoopbackStack::new(listener.local_addr().unwrap().port()));
    assert!(daemon.insert_test_stack(cat.to_string(), Arc::clone(&node) as _));
    let other = Party::new();
    let id_c = other.device_id();
    assert_ne!(id_c, id_b, "C has another Device ID");
    let far_end = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        // C knows the key of the daemon, so only the pin of the dialer
        // can end the handshake.
        accept_as(stream, &other, vec![local_key], true)
            .await
            .map(|_| ())
    });

    let result = lptr_daemon::dial_peer_by_id(&daemon, &id_b).await;
    let far_end = tokio::time::timeout(std::time::Duration::from_secs(10), far_end)
        .await
        .expect("the far end ends")
        .expect("the far end task runs");

    assert!(
        matches!(result, Err(lptr_daemon::DialError::NoAddress)),
        "the walk gives up the node: {:?}",
        result.err()
    );
    assert_eq!(node.dials(), 1, "the walk dials the node once");
    assert!(far_end.is_err(), "the handshake fails at the far end");
    let sessions = daemon.sessions().lock().unwrap();
    assert!(sessions.get(&id_b).is_none(), "no Session with B");
    assert!(sessions.get(&id_c).is_none(), "no Session with C");
}

/// Accept connections as the listener of an older release.
///
/// Each connection gets the version rule of `version`. A dialer of this
/// release therefore gets the version answer.
fn spawn_old_listener(
    listener: tokio::net::TcpListener,
    peer: Arc<Party>,
    version: u8,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let configs = lptr_secure::ServerConfigs::new(
            peer.signer(),
            Arc::new(common::TestTrust { known: Vec::new() }),
            Arc::new(common::TestGate(false)),
        )
        .expect("the listener configurations must build");
        while let Ok((stream, _)) = listener.accept().await {
            let _ = lptr_secure::accept_as_version(stream, &configs, version).await;
        }
    })
}

/// The walk ends at the version answer of a listed node.
///
/// Two running profiles have no hint of the peer. The node of the old
/// profile answers with the wire version 4. The node of the other
/// profile is a live listener of this release. The walk takes the first peer list that is ready.
/// So the read of the live profile waits until the walk dialed the old
/// node. The dial must end with the version answer, and the walk must
/// not dial the second node.
///
/// Falsification: let the walk go on to the next node after a version
/// answer in `dial_session_on`. The second node then gives a Session,
/// and the error and the dial-count assertions go RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_walk_ends_at_the_version_answer_of_a_listed_node() {
    let tmp = tempfile::TempDir::new().unwrap();
    write_profiles(tmp.path(), &[("old-net", 300), ("live-net", 100)]);
    let (daemon, peer, id_b) = setup_daemon_with_peer(tmp.path()).await;
    let local_key = daemon.identity().public_key().clone();

    let old = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let old_stack = Arc::new(ListedStack {
        inner: LoopbackStack::new(old.local_addr().unwrap().port()),
        address: "10.99.0.4",
        wait_for: None,
    });
    assert!(daemon.insert_test_stack("old-net".to_string(), Arc::clone(&old_stack) as _));
    let old_task = spawn_old_listener(old, Arc::clone(&peer), 4);

    let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let live_stack = Arc::new(ListedStack {
        inner: LoopbackStack::new(live.local_addr().unwrap().port()),
        address: "10.99.0.5",
        wait_for: Some(Arc::clone(&old_stack)),
    });
    assert!(daemon.insert_test_stack("live-net".to_string(), Arc::clone(&live_stack) as _));
    let responder = spawn_responder(live, Arc::clone(&peer), vec![local_key]);

    let result = lptr_daemon::dial_peer_by_id(&daemon, &id_b).await;
    old_task.abort();
    responder.abort();

    match result {
        Err(lptr_daemon::DialError::PeerVersion { ours, theirs }) => {
            assert_eq!(ours, lptr_proto::PROTOCOL_VERSION, "ours is this release");
            assert_eq!(theirs, 4, "theirs is the version of the answer");
        }
        other => panic!("the dial must end at the version answer, got: {other:?}"),
    }
    assert_eq!(
        old_stack.inner.dials(),
        1,
        "the walk dials the old node once"
    );
    assert_eq!(
        live_stack.inner.dials(),
        0,
        "the walk must not dial the node after the version answer"
    );
}

/// The address hints of one peer, as plain values.
fn hint_values(daemon: &Daemon, peer: &DeviceId) -> Vec<(String, String, u16, u64, u64)> {
    let reg = daemon.network_registry().lock().unwrap();
    let hints = lptr_daemon::network::hints::HintStore::load(reg.data_dir());
    hints
        .hints_for_device(&peer.full())
        .into_iter()
        .map(|(profile, hint)| {
            (
                profile.to_string(),
                hint.address.clone(),
                hint.port,
                hint.last_success_utc,
                hint.profile_added_utc,
            )
        })
        .collect()
}

/// A version answer changes no state.
///
/// One running profile has no hint of the peer. Its listed node answers
/// with the wire version 4. The dial must end with the version answer.
/// The dial must not change the hints of the peer. It must not change
/// the change count of the Service.
///
/// Falsification: record the route of the node after a version answer
/// in `dial_session_on`. The hint store then holds the node, the change
/// count grows, and both assertions go RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_version_answer_changes_no_state() {
    let tmp = tempfile::TempDir::new().unwrap();
    write_profiles(tmp.path(), &[("old-net", 300)]);
    let (daemon, peer, id_b) = setup_daemon_with_peer(tmp.path()).await;

    let old = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let old_stack = Arc::new(ListedStack {
        inner: LoopbackStack::new(old.local_addr().unwrap().port()),
        address: "10.99.0.4",
        wait_for: None,
    });
    assert!(daemon.insert_test_stack("old-net".to_string(), Arc::clone(&old_stack) as _));
    let old_task = spawn_old_listener(old, Arc::clone(&peer), 4);

    let hints_before = hint_values(&daemon, &id_b);
    let changes_before = daemon.changes().sequence();
    let result = lptr_daemon::dial_peer_by_id(&daemon, &id_b).await;
    let changes_after = daemon.changes().sequence();
    let hints_after = hint_values(&daemon, &id_b);
    old_task.abort();

    assert!(
        matches!(
            result,
            Err(lptr_daemon::DialError::PeerVersion { theirs: 4, .. })
        ),
        "the dial must end at the version answer, got: {result:?}"
    );
    assert_eq!(old_stack.inner.dials(), 1, "the walk dials the old node");
    assert_eq!(hints_after, hints_before, "a version answer writes no hint");
    assert_eq!(
        changes_after, changes_before,
        "a version answer publishes no change"
    );
}

/// The walk ends at the version answer of a Tailcat peer.
///
/// The Tailcat profile holds the token of the peer. Its node answers
/// with the wire version 4. An older EasyTier profile holds a hint of
/// the peer, and a live listener of this release stands behind it. The
/// dial must end with the version answer and both wire versions. The
/// walk dials the Tailcat node once and never dials the hint. The
/// answer changes no hint and publishes no change.
///
/// Falsification: let the walk go on after a version answer of the
/// Tailcat attempt in `dial_session_on`. The hint then gives a Session,
/// and the error assertion goes RED.
#[cfg(feature = "net-tailcat")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_walk_ends_at_the_version_answer_of_a_tailcat_peer() {
    let tmp = tempfile::TempDir::new().unwrap();
    let (cat, hinted) = ("tailcat-00112233445566e4", "easytier-00112233445566e5");
    write_typed_profiles(
        tmp.path(),
        &[(hinted, "easytier", 100), (cat, "tailcat", 200)],
    );
    let (daemon, peer, id_b) = setup_daemon_with_peer(tmp.path()).await;
    save_tailcat_peer(tmp.path(), cat, &id_b);
    let local_key = daemon.identity().public_key().clone();

    let old = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let old_node = Arc::new(LoopbackStack::new(old.local_addr().unwrap().port()));
    assert!(daemon.insert_test_stack(cat.to_string(), Arc::clone(&old_node) as _));
    let old_task = spawn_old_listener(old, Arc::clone(&peer), 4);

    let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let live_node = Arc::new(LoopbackStack::new(live.local_addr().unwrap().port()));
    assert!(daemon.insert_test_stack(hinted.to_string(), Arc::clone(&live_node) as _));
    let responder = spawn_responder(live, Arc::clone(&peer), vec![local_key]);
    let mut hints = lptr_daemon::network::hints::HintStore::load(tmp.path());
    hints.put(&id_b.full(), hinted, "10.99.0.5", 47100, 1000, 100);
    hints.save().unwrap();

    let hints_before = hint_values(&daemon, &id_b);
    assert_eq!(hints_before.len(), 1, "the live candidate has a hint");
    let changes_before = daemon.changes().sequence();
    let result = lptr_daemon::dial_peer_by_id(&daemon, &id_b).await;
    let changes_after = daemon.changes().sequence();
    let hints_after = hint_values(&daemon, &id_b);
    old_task.abort();
    responder.abort();

    match result {
        Err(lptr_daemon::DialError::PeerVersion { ours, theirs }) => {
            assert_eq!(ours, lptr_proto::PROTOCOL_VERSION, "ours is this release");
            assert_eq!(theirs, 4, "theirs is the version of the answer");
        }
        other => panic!("the dial must end at the version answer, got: {other:?}"),
    }
    assert_eq!(old_node.dials(), 1, "the walk dials the Tailcat node once");
    assert_eq!(live_node.dials(), 0, "the walk must not dial the hint");
    assert_eq!(hints_after, hints_before, "a version answer writes no hint");
    assert_eq!(
        changes_after, changes_before,
        "a version answer publishes no change"
    );
}
