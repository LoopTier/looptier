//! Tests of the link manager at the failure counter.

mod common;

use common::{MATERIAL, break_file, capture, lines_with, make_point, make_stores, outcome_with};
use lptr_trust::link::{Direction, LinkKind};

/// The name of the state file of the failure counter.
const STATE_FILE: &str = "link-state.json";

/// A failed save of the failure counter reaches the log.
///
/// The state file cannot take a write: a directory holds its name. The
/// manager then counts two failures, one at each place that counts one.
/// The first is a wrong pick at the end that validates it. The second is
/// an empty pick at the dialer of a grant flow. Each count writes one
/// warn line that names the state file relative to the data folder. No
/// line holds the absolute folder. No call panics, and each call keeps
/// its answer.
///
/// Falsification: drop the result of the save in `validate_pick` of
/// `lptr-trust/src/link.rs` again. The first line count then goes RED.
/// Do the same in `record_failure` of that file. The second line count
/// then goes RED.
#[test]
fn record_failure_save_error_is_logged() {
    let local = make_point();
    let stores = make_stores(&local.id);
    break_file(stores.dir.path(), STATE_FILE);
    let folder = stores.dir.path().display().to_string();
    let named = format!("(file {STATE_FILE})");
    let (lines, _guard) = capture();

    // The first place: a wrong pick at the responder of a control flow.
    let peer = make_point();
    let correct = {
        let mut manager = stores.manager.lock().expect("the manager lock must hold");
        let id = manager
            .create_inbound(
                &peer.id,
                outcome_with(&peer, Some(MATERIAL)),
                "Peer",
                LinkKind::Control,
            )
            .expect("the request must start");
        let (_triple, _cards, true_index) = manager.allow(&id).expect("the allow must pass");
        manager
            .validate_pick(&id, (true_index + 1) % 3, Direction::Inbound)
            .expect("the check of the pick must answer")
    };
    assert!(!correct, "the wrong pick must fail");
    let warned = lines_with(&lines, &["WARN", &named]);
    assert_eq!(
        warned.len(),
        1,
        "the wrong pick must write one warn line that names {STATE_FILE}: {warned:?}"
    );

    // The second place: an empty pick at the dialer of a grant flow.
    let other = make_point();
    {
        let mut manager = stores.manager.lock().expect("the manager lock must hold");
        let id = manager
            .create_outbound(
                &other.id,
                outcome_with(&other, Some(MATERIAL)),
                LinkKind::Grant,
            )
            .expect("the request must start");
        manager
            .start_grant_verification(&id)
            .expect("the verification must start");
        manager
            .record_failure(&id, Direction::Outbound)
            .expect("the count of the failure must answer");
    }
    let warned = lines_with(&lines, &["WARN", &named]);
    assert_eq!(
        warned.len(),
        2,
        "the empty pick must write a second warn line that names {STATE_FILE}: {warned:?}"
    );
    let absolute = lines_with(&lines, &[&folder]);
    assert!(
        absolute.is_empty(),
        "no line holds the absolute folder {folder}: {absolute:?}"
    );

    // The counter in memory still holds both failures.
    let manager = stores.manager.lock().expect("the manager lock must hold");
    let counter = manager
        .failure_counter()
        .lock()
        .expect("the counter lock must hold");
    assert_eq!(
        counter.consecutive, 2,
        "the counter must hold both failures"
    );
}
