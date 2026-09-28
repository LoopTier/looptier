//! Command-line tests of `lptr point remove`.
//!
//! Every case starts a real service with no local discovery. The trust
//! file comes from a seeded record, so the case needs no link flow.

mod common;

use common::seeded::{Markers, run_lptr, texts, write_trust};
use common::{ServiceProcess, trust_file, write_identity};
use std::sync::{Arc, Barrier};
use tempfile::TempDir;

/// The link and grant time of the seeded record (Unix seconds).
const SEEDED: u64 = 1_789_000_000;

/// The line of a remove that finds no record.
const NO_LINK_LINE: &str = "no link with the target point exists";

/// Two removes of one Point at the same time give one success.
///
/// The service holds one record with both markers. Two `point remove`
/// commands for that Point start together. One command removes the
/// record and exits with code 0. The other finds no record: it reports
/// the missing link and exits with code 1. The trust file then loads,
/// and it holds no record. A third remove reads the same store and
/// reports the missing link.
///
/// Falsification: answer a prefix that names no record with success in
/// `remove_peer_by_prefix` of `lptr-daemon/src/session_lifecycle.rs`.
/// The second command then passes too, and the exit assertion goes RED.
#[test]
fn concurrent_removes() {
    let tmp = TempDir::new().expect("the data directory must exist");
    let tmp_peer = TempDir::new().expect("the data directory must exist");
    write_identity(tmp.path());
    write_identity(tmp_peer.path());
    let both = Markers {
        grant: Some(SEEDED),
        link: Some(SEEDED),
    };
    let peer_id = write_trust(tmp.path(), &[(tmp_peer.path(), both)]).remove(0);
    let _service = ServiceProcess::builder(tmp.path())
        .without_local_discovery()
        .start();

    // A barrier releases both commands at the same moment.
    let prefix = peer_id[..8].to_string();
    let barrier = Arc::new(Barrier::new(2));
    let commands: Vec<_> = (0..2)
        .map(|_| {
            let barrier = Arc::clone(&barrier);
            let dir = tmp.path().to_path_buf();
            let prefix = prefix.clone();
            std::thread::spawn(move || {
                barrier.wait();
                run_lptr(&dir, &["point", "remove", &prefix])
            })
        })
        .collect();
    let outputs: Vec<std::process::Output> = commands
        .into_iter()
        .map(|command| command.join().expect("the command thread must finish"))
        .collect();

    let mut codes: Vec<Option<i32>> = outputs.iter().map(|output| output.status.code()).collect();
    codes.sort();
    let report: Vec<(String, String)> = outputs.iter().map(texts).collect();
    assert_eq!(
        codes,
        vec![Some(0), Some(1)],
        "one remove must pass and one must fail: {report:?}"
    );
    for (output, (stdout, stderr)) in outputs.iter().zip(&report) {
        match output.status.code() {
            Some(0) => assert!(
                stdout.contains("point removed"),
                "the remove that passes must report the removal: {stdout} {stderr}"
            ),
            _ => assert!(
                stderr.contains(NO_LINK_LINE),
                "the remove that fails must report the missing link: {stdout} {stderr}"
            ),
        }
    }

    // The trust file loads, and it holds no record.
    let file = trust_file(tmp.path()).expect("the trust file must stay");
    assert_eq!(
        file["peers"].as_array().map(Vec::len),
        Some(0),
        "the trust file must hold no record: {file}"
    );
    let store = lptr_trust::store::TrustStore::load(tmp.path().to_path_buf())
        .expect("the trust file must load");
    assert!(store.is_empty(), "the loaded store must hold no record");

    // The service reads the same store.
    let third = run_lptr(tmp.path(), &["point", "remove", &prefix]);
    let (stdout, stderr) = texts(&third);
    assert_eq!(
        third.status.code(),
        Some(1),
        "a third remove must find no record: {stdout} {stderr}"
    );
    assert!(
        stderr.contains(NO_LINK_LINE),
        "a third remove must report the missing link: {stderr}"
    );
}
