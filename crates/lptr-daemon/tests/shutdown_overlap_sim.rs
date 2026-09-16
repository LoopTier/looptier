//! Simulation test for the shutdown of the overlay stacks.
//!
//! The service can hold more than one overlay stack. The shutdown
//! closes every stack at the same time, and it joins every accept task
//! at the same time. The stop of the service therefore costs one
//! bound, and not one bound for each stack.
//!
//! The test needs no embedded stack. Two stacks of the test hold their
//! close for a fixed time, and two tasks never end by themselves.

use lptr_daemon::Daemon;
use lptr_transport::TransportError;
use lptr_transport::stack::{
    AcceptResult, BoxFut, ConnResult, NetworkStack, OverlayPeer, StackState,
};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The time that each stack of the test holds its close.
///
/// The value stays below the close deadline of the daemon
/// ([`lptr_daemon::NETWORK_CLOSE_DEADLINE`], eight seconds), so both
/// closes end by themselves.
const CLOSE_HOLD: Duration = Duration::from_millis(2500);

/// The join bound of one accept task inside the daemon.
///
/// The daemon holds the value in a private constant. A task that never
/// ends gets an abort after this time.
const TASK_BOUND: Duration = Duration::from_secs(2);

/// The margin of the stop bound.
///
/// The bound covers one close and one join, plus this margin for the
/// load of the test host.
const MARGIN: Duration = Duration::from_millis(1250);

/// A stack whose close holds its caller for a fixed time.
struct SlowStack {
    /// The time that the close holds.
    hold: Duration,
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
        Box::pin(async {
            Err(TransportError::Io {
                context: "dial".into(),
                source: std::io::Error::other("the test stack dials nothing"),
            })
        })
    }

    fn listen(&self, _port: u16) -> BoxFut<'_, AcceptResult> {
        Box::pin(async {
            Err(TransportError::Io {
                context: "listen".into(),
                source: std::io::Error::other("the test stack listens nowhere"),
            })
        })
    }

    fn close(&self) -> BoxFut<'_, ()> {
        Box::pin(async move { tokio::time::sleep(self.hold).await })
    }
}

/// The shutdown closes two stacks and joins two tasks at the same
/// time.
///
/// The stop costs one close hold plus one task bound. A sequential
/// step would cost two of one of them.
///
/// Falsification 1: replace the close `JoinSet` of
/// `Daemon::shutdown_overlays` with a loop that awaits each close in
/// turn. The stop then costs two close holds. It runs past the bound,
/// and the assertion fails.
///
/// Falsification 2: replace the join `JoinSet` of the same function
/// with a loop that awaits each task in turn. The stop then costs two
/// task bounds. It runs past the bound, and the assertion fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_shutdown_closes_and_joins_at_the_same_time() {
    let tmp = tempfile::TempDir::new().expect("the temporary directory must open");
    let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon must start"));

    for name in ["slow-one", "slow-two"] {
        assert!(
            daemon.insert_test_stack(name.to_string(), Arc::new(SlowStack { hold: CLOSE_HOLD })),
            "the overlay state must take the stack {name}"
        );
    }
    for _ in 0..2 {
        // The task never ends by itself, so the shutdown must abort it
        // at its bound.
        let handle = tokio::spawn(async { std::future::pending::<()>().await });
        assert!(
            daemon.push_test_task(handle),
            "the overlay state must take the accept task"
        );
    }

    let start = Instant::now();
    daemon.shutdown_overlays().await;
    let took = start.elapsed();

    let bound = CLOSE_HOLD + TASK_BOUND + MARGIN;
    assert!(
        took < bound,
        "the shutdown must cost one close and one join: {took:?} against {bound:?}"
    );
}
