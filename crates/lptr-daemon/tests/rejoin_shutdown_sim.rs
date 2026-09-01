//! Simulation test for the rejoin loop under a shutdown signal.
//!
//! The service starts the rejoin loop at start. A shutdown can arrive
//! while the loop runs. The loop must stop before the next profile
//! join starts.

use lptr_daemon::Daemon;
use lptr_daemon::network::{NetworkState, NetworkType};
use std::sync::Arc;

/// A shutdown signal stops the rejoin loop before the first join.
///
/// The saved profile keeps its start state. The loop does not start the
/// profile, so it records no error state.
///
/// Falsification: remove the shutdown check at the top of the
/// `rejoin_saved_profiles` loop -> the loop starts the profile. In a
/// build with EasyTier the secret read fails first. In a build without
/// EasyTier the disabled type ends the profile first. Both branches set
/// the state to `Error`.
#[tokio::test]
async fn shutdown_stops_the_rejoin_loop_before_the_first_join() {
    let tmp = tempfile::TempDir::new().unwrap();
    let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());

    // Save one profile that cannot start: the state directory holds no
    // secret file. Without the shutdown check the loop records `Error`
    // before any join, at the secret read or at the disabled type.
    let profile_id = "ez-rejoin-shutdown".to_string();
    {
        let mut reg = daemon.network_registry().lock().unwrap();
        reg.add(
            profile_id.clone(),
            NetworkType::Easytier,
            "shutdown-net".to_string(),
            Some(serde_json::json!({ "network_id": "shutdown-net" })),
        )
        .expect("the registry must accept the profile");
    }

    daemon.signal_shutdown();
    daemon.rejoin_saved_profiles().await;

    let state = daemon
        .network_registry()
        .lock()
        .unwrap()
        .profiles()
        .into_iter()
        .find(|p| p.id == profile_id)
        .map(|p| p.state)
        .expect("the profile must stay in the registry");
    assert_eq!(
        state,
        NetworkState::Joining,
        "a shutdown signal must stop the rejoin loop before the join"
    );
}
