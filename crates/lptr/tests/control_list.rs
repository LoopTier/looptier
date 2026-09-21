//! Command-line tests of `lptr control list`.
//!
//! Every case starts a real service and drives the commands through the
//! real binary. The trust files come from seeded records, so each case
//! names the markers of both ends.
//!
//! Every case starts a service, so every name carries the `lan_` prefix.
//! A case that needs a peer on the local network carries the `ignore`
//! mark of the other live link cases. It needs a DNS-SD daemon.

mod common;

use common::seeded::{
    Markers, UNSAFE_NAME_CHARACTERS, UNSAFE_PEER_NAME, VISIBLE_ROW_NAME, column_start_of,
    debug_service, keys_of, log_line_with, row_of, run_json, run_lptr, texts, wait_for_discovery,
    write_trust, write_trust_named,
};
use common::{ServiceProcess, record_of, trust_file, write_identity};
use std::path::Path;
use std::time::Duration;
use tempfile::TempDir;

/// The link time of the first seeded link (Unix seconds).
const FIRST_LINK: u64 = 1_789_000_000;

/// The link time of the second seeded link (Unix seconds).
const SECOND_LINK: u64 = 1_789_000_600;

/// The grant time of a seeded grant (Unix seconds).
///
/// The value lies days before the link times. A row that shows the
/// grant time therefore differs from a row that shows the link time.
const GRANTED_AT: u64 = 1_788_000_000;

/// The line of `control list` without a row.
const NO_LINKS_LINE: &str = "no control links";

/// The line of a refused stream without a grant.
const NO_GRANT_LINE: &str = "no grant exists for that point";

/// How long a case waits before it reads that no Session opened.
const SESSION_QUIET: Duration = Duration::from_secs(2);

/// A record that this Point controls, linked at the first link time.
const LINK: Markers = Markers {
    grant: None,
    link: Some(FIRST_LINK),
};

/// A record that controls this Point and that this Point does not
/// control.
const GRANT: Markers = Markers {
    grant: Some(GRANTED_AT),
    link: None,
};

/// A record with a link in both directions.
const BOTH: Markers = Markers {
    grant: Some(GRANTED_AT),
    link: Some(FIRST_LINK),
};

/// Make the named count of data directories, each with an identity.
///
/// The call starts no service.
fn points(count: usize) -> Vec<TempDir> {
    (0..count)
        .map(|_| {
            let dir = TempDir::new().expect("the data directory must exist");
            write_identity(dir.path());
            dir
        })
        .collect()
}

/// Run one table command that must succeed and return its stdout.
///
/// The command must print nothing to stderr.
fn run_table(data_dir: &Path, args: &[&str]) -> String {
    let output = run_lptr(data_dir, args);
    let (stdout, stderr) = texts(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{args:?} must succeed: {stdout} {stderr}"
    );
    assert!(stderr.is_empty(), "{args:?} must print no error: {stderr}");
    stdout
}

/// Count the rows of one Point in the output of a list command.
fn rows_of(stdout: &str, peer_id: &str) -> usize {
    let short = &peer_id[..lptr_identity::device_id::SHORT_LEN];
    stdout
        .lines()
        .filter(|line| line.starts_with(short))
        .count()
}

/// Return the JSON entries of one Point in the output of a list command.
fn entries_of(json: &serde_json::Value, peer_id: &str) -> Vec<serde_json::Value> {
    let short = &peer_id[..lptr_identity::device_id::SHORT_LEN];
    json["points"]
        .as_array()
        .unwrap_or_else(|| panic!("the JSON must hold points: {json}"))
        .iter()
        .filter(|point| point["short_id"] == short)
        .cloned()
        .collect()
}

/// `control list` shows two controlled Points with their status.
///
/// My Point controls two Points. The first one runs a service, and my
/// Point sees it on the local network. The second one runs no service.
/// The table holds POINT, NAME, SINCE, and STATUS. SINCE holds the link
/// time in the time form of `grant list`. The first row reads online,
/// and the second row reads offline. The JSON form holds the same
/// state. Neither end opens a Session for the list.
///
/// Falsification: set `online` to true in `handle_control_list` of
/// `lptr-daemon/src/router.rs`. The run then fails on "the stopped
/// Point is offline".
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_control_list_two_rows_and_status() {
    let dirs = points(3);
    let (mine, online, offline) = (dirs[0].path(), dirs[1].path(), dirs[2].path());
    let second = Markers {
        grant: None,
        link: Some(SECOND_LINK),
    };
    let ids = write_trust(mine, &[(online, LINK), (offline, second)]);
    // The online Point holds the grant of my Point. A dial from my Point
    // would therefore pass, and the log would show the Session.
    let mine_id = write_trust(online, &[(mine, GRANT)]).remove(0);

    let my_service = debug_service(mine);
    let online_service = debug_service(online);
    wait_for_discovery(&my_service, &ids[0]);

    let stdout = run_table(mine, &["control", "list"]);
    let header = stdout.lines().next().unwrap_or_default();
    let columns: Vec<&str> = header.split_whitespace().collect();
    assert_eq!(
        columns,
        ["POINT", "NAME", "SINCE", "STATUS"],
        "the header must name the four columns: {stdout}"
    );
    assert_eq!(
        stdout.lines().count(),
        3,
        "the list must hold two rows: {stdout}"
    );

    let first = row_of(&stdout, &ids[0]);
    assert!(
        first.contains("peer"),
        "the row must name the Point: {first}"
    );
    assert!(
        first.contains(&lptr_daemon::format_unix_time(FIRST_LINK)),
        "the row must hold the link time: {first}"
    );
    assert!(
        first.trim_end().ends_with("online"),
        "the running Point is online: {first}"
    );
    let second_row = row_of(&stdout, &ids[1]);
    assert!(
        second_row.contains("peer"),
        "the row must name the Point: {second_row}"
    );
    assert!(
        second_row.contains(&lptr_daemon::format_unix_time(SECOND_LINK)),
        "the row must hold the link time: {second_row}"
    );
    assert!(
        second_row.trim_end().ends_with("offline"),
        "the stopped Point is offline: {second_row}"
    );
    assert!(
        stdout.find(&ids[0][..12]) < stdout.find(&ids[1][..12]),
        "the rows come in the order of the link time: {stdout}"
    );

    let json = run_json(mine, &["control", "list", "--json"]);
    let points = json["points"]
        .as_array()
        .expect("the JSON must hold points");
    assert_eq!(points.len(), 2, "the JSON must hold two points: {json}");
    assert_eq!(points[0]["short_id"], ids[0][..12]);
    assert_eq!(
        points[0]["online"], true,
        "the running Point is online: {json}"
    );
    assert_eq!(points[1]["short_id"], ids[1][..12]);
    assert_eq!(
        points[1]["online"], false,
        "the stopped Point is offline: {json}"
    );

    // No end opened a Session. A Session writes its ready record at
    // both ends.
    std::thread::sleep(SESSION_QUIET);
    assert_eq!(
        log_line_with(&my_service, "linked session ready", &ids[0]),
        None,
        "the list must open no Session at my Point"
    );
    assert_eq!(
        log_line_with(&online_service, "linked session ready", &mine_id),
        None,
        "the list must open no Session at the controlled Point"
    );
}

/// `control list` on a fresh service prints the catalog message.
///
/// The service holds no record. The table form prints the message and
/// exits with zero. The JSON form holds an empty list. The service
/// writes no trust file.
///
/// Falsification: return the no-link error for an empty list in
/// `handle_control_list` of `lptr-daemon/src/router.rs`. The run then
/// fails on "an empty list must exit with zero".
#[test]
fn lan_control_list_empty_exits_zero() {
    let tmp = TempDir::new().expect("the data directory must exist");
    let _service = ServiceProcess::start(tmp.path());

    let output = run_lptr(tmp.path(), &["control", "list"]);
    let (stdout, stderr) = texts(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "an empty list must exit with zero: {stdout} {stderr}"
    );
    assert_eq!(
        stdout.trim(),
        NO_LINKS_LINE,
        "the list must print the message"
    );
    assert!(stderr.is_empty(), "the list must print no error: {stderr}");

    let json = run_json(tmp.path(), &["control", "list", "--json"]);
    assert_eq!(
        json,
        serde_json::json!({ "points": [] }),
        "the JSON form must hold an empty list"
    );
    assert!(
        trust_file(tmp.path()).is_none(),
        "the list must write no trust file"
    );
}

/// A Point that controls my Point alone is not in `control list`.
///
/// My Point holds two records. The first Point controls my Point, and
/// my Point does not control it. My Point controls the second Point.
/// `control list` holds the second Point alone, in the table and in
/// the JSON form. `grant list` holds the first Point alone.
///
/// Falsification: read the grant marker in `controlled_points` of
/// `lptr-daemon/src/router.rs`. The run then fails on "the Point that
/// controls mine must not be in control list".
#[test]
fn lan_grant_only_peer_not_in_control_list() {
    let dirs = points(3);
    let (mine, controller, controlled) = (dirs[0].path(), dirs[1].path(), dirs[2].path());
    let ids = write_trust(mine, &[(controller, GRANT), (controlled, LINK)]);
    let _service = ServiceProcess::start(mine);

    let control = run_table(mine, &["control", "list"]);
    assert_eq!(
        rows_of(&control, &ids[0]),
        0,
        "the Point that controls mine must not be in control list: {control}"
    );
    assert_eq!(
        rows_of(&control, &ids[1]),
        1,
        "the controlled Point must be in control list: {control}"
    );
    assert_eq!(
        control.lines().count(),
        2,
        "control list must hold one row: {control}"
    );

    let json = run_json(mine, &["control", "list", "--json"]);
    assert!(
        entries_of(&json, &ids[0]).is_empty(),
        "the JSON form must not hold the Point that controls mine: {json}"
    );
    assert_eq!(
        entries_of(&json, &ids[1]).len(),
        1,
        "the JSON form must hold the controlled Point: {json}"
    );

    let grant = run_table(mine, &["grant", "list"]);
    assert_eq!(
        rows_of(&grant, &ids[0]),
        1,
        "the Point that controls mine must be in grant list: {grant}"
    );
    assert_eq!(
        rows_of(&grant, &ids[1]),
        0,
        "the controlled Point must not be in grant list: {grant}"
    );
}

/// A Point with a link in both directions is in both lists once.
///
/// My Point holds three records. The first Point has both links. My
/// Point controls the second Point. The third Point controls my Point.
/// The first Point has one row in `control list` and one row in `grant
/// list`. The JSON forms hold one entry in each list too. Its SINCE
/// value is the link time, and its GRANTED value is the grant time.
///
/// Falsification: read the grant time for SINCE in `controlled_points`
/// of `lptr-daemon/src/router.rs`. The run then fails on "SINCE must
/// hold the link time".
#[test]
fn lan_both_directions_in_both_lists() {
    let dirs = points(4);
    let (mine, both, controlled, controller) = (
        dirs[0].path(),
        dirs[1].path(),
        dirs[2].path(),
        dirs[3].path(),
    );
    let ids = write_trust(
        mine,
        &[(both, BOTH), (controlled, LINK), (controller, GRANT)],
    );
    let _service = ServiceProcess::start(mine);

    let control = run_table(mine, &["control", "list"]);
    assert_eq!(
        rows_of(&control, &ids[0]),
        1,
        "control list must hold the Point once: {control}"
    );
    assert!(
        row_of(&control, &ids[0]).contains(&lptr_daemon::format_unix_time(FIRST_LINK)),
        "SINCE must hold the link time: {control}"
    );
    assert_eq!(control.lines().count(), 3, "two rows: {control}");

    let grant = run_table(mine, &["grant", "list"]);
    assert_eq!(
        rows_of(&grant, &ids[0]),
        1,
        "grant list must hold the Point once: {grant}"
    );
    assert!(
        row_of(&grant, &ids[0]).contains(&lptr_daemon::format_unix_time(GRANTED_AT)),
        "GRANTED must hold the grant time: {grant}"
    );
    assert_eq!(grant.lines().count(), 3, "two rows: {grant}");

    let control_json = run_json(mine, &["control", "list", "--json"]);
    let entries = entries_of(&control_json, &ids[0]);
    assert_eq!(
        entries.len(),
        1,
        "the control JSON must hold the Point once: {control_json}"
    );
    assert_eq!(entries[0]["since"], FIRST_LINK);
    let grant_json = run_json(mine, &["grant", "list", "--json"]);
    let entries = entries_of(&grant_json, &ids[0]);
    assert_eq!(
        entries.len(),
        1,
        "the grant JSON must hold the Point once: {grant_json}"
    );
    assert_eq!(entries[0]["granted"], GRANTED_AT);
}

/// A revoke that my Point has not seen leaves the Point in the list.
///
/// Each Point controlled the other. My Point already took the grant of
/// the Target back. My record of the Target therefore holds the
/// control-link marker alone. My service is stopped. The Target then revokes the
/// grant of my Point, and my trust file keeps its bytes.
///
/// My service starts and sees the Target on the local network.
/// `control list` still lists the Target, and neither end opens a
/// Session for the list. My Point then runs `grant add`. That command
/// opens the gated grant stream, the one stream purpose that a command
/// can open today. The gate of the Target reads no grant and refuses
/// it with the `no_grant` line. My record keeps its marker, and the
/// Target stays in `control list`. The simulation case
/// `stream_gate::revoked_point_terminal_stream_gets_no_grant` covers
/// the terminal stream.
///
/// Falsification: call `get_or_dial` for each row in
/// `handle_control_list` of `lptr-daemon/src/router.rs`. The run then
/// fails on "the list must open no Session at my Point".
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_stale_revoke_still_listed_no_connection() {
    let dirs = points(2);
    let (mine, target) = (dirs[0].path(), dirs[1].path());
    let target_id = write_trust(mine, &[(target, LINK)]).remove(0);
    let mine_id = write_trust(target, &[(mine, BOTH)]).remove(0);

    // My service is stopped while the Target revokes the grant.
    let target_service = debug_service(target);
    let mine_before = std::fs::read(mine.join("trust.json")).expect("my trust file must exist");
    let revoke = run_table(target, &["grant", "revoke", &mine_id[..8]]);
    assert!(
        revoke.contains("sessions closed: 0"),
        "no Session was open at the revoke: {revoke}"
    );
    let at_target = record_of(target, &mine_id).expect("the record must stay at the Target");
    assert!(
        at_target["control_grant"].is_null(),
        "the Target must hold no grant of my Point: {at_target}"
    );
    assert_eq!(
        std::fs::read(mine.join("trust.json")).expect("my trust file must stay"),
        mine_before,
        "my stopped Point must not see the revoke"
    );

    let my_service = debug_service(mine);
    wait_for_discovery(&my_service, &target_id);

    let listed = run_table(mine, &["control", "list"]);
    assert_eq!(
        rows_of(&listed, &target_id),
        1,
        "the Target must stay in control list: {listed}"
    );
    assert!(
        row_of(&listed, &target_id).contains(&lptr_daemon::format_unix_time(FIRST_LINK)),
        "the row must hold the link time: {listed}"
    );

    // No end opened a Session. A Session writes its ready record at
    // both ends.
    std::thread::sleep(SESSION_QUIET);
    assert_eq!(
        log_line_with(&my_service, "linked session ready", &target_id),
        None,
        "the list must open no Session at my Point"
    );
    assert_eq!(
        log_line_with(&target_service, "linked session ready", &mine_id),
        None,
        "the list must open no Session at the Target"
    );

    let offer = run_lptr(mine, &["grant", "add", &target_id[..8]]);
    let (offer_out, offer_err) = texts(&offer);
    assert_eq!(
        offer.status.code(),
        Some(1),
        "the refused stream must exit with one: {offer_out} {offer_err}"
    );
    assert!(
        offer_err.contains(NO_GRANT_LINE),
        "the gate must refuse with no_grant: {offer_out} {offer_err}"
    );

    assert_eq!(
        std::fs::read(mine.join("trust.json")).expect("my trust file must stay"),
        mine_before,
        "the refusal must leave my trust file as it was"
    );
    let relisted = run_table(mine, &["control", "list"]);
    assert_eq!(
        rows_of(&relisted, &target_id),
        1,
        "the Target must stay in control list after the refusal: {relisted}"
    );
}

/// `control list --json` holds the four keys of each Point.
///
/// My Point controls two Points and holds one record without a link.
/// The JSON holds the two links in the order of the link time. Each
/// entry holds `short_id`, `name`, `since`, and `online` and no other
/// key. `since` holds the raw Unix time, and the table form renders the
/// same time.
///
/// Falsification: drop the `since` key in `print_control_list_json` of
/// `lptr/src/commands/control.rs`. The run then fails on "each entry
/// holds the four keys".
#[test]
fn lan_control_list_json_shape() {
    let dirs = points(4);
    let (mine, first, second, controller) = (
        dirs[0].path(),
        dirs[1].path(),
        dirs[2].path(),
        dirs[3].path(),
    );
    let later = Markers {
        grant: None,
        link: Some(SECOND_LINK),
    };
    let ids = write_trust(mine, &[(second, later), (first, LINK), (controller, GRANT)]);
    let _service = ServiceProcess::start(mine);

    let json = run_json(mine, &["control", "list", "--json"]);
    assert_eq!(
        keys_of(&json),
        ["points"],
        "the top level holds points: {json}"
    );
    let points = json["points"].as_array().expect("points must be a list");
    assert_eq!(points.len(), 2, "the list holds the links only: {json}");
    for point in points {
        assert_eq!(
            keys_of(point),
            ["name", "online", "short_id", "since"],
            "each entry holds the four keys: {point}"
        );
        assert_eq!(point["name"], "peer");
        assert_eq!(point["online"], false, "no source names the Point: {point}");
    }
    assert_eq!(
        points[0]["short_id"],
        ids[1][..12],
        "the first link comes first"
    );
    assert_eq!(points[0]["since"], FIRST_LINK);
    assert_eq!(points[1]["short_id"], ids[0][..12]);
    assert_eq!(points[1]["since"], SECOND_LINK);

    let table = run_table(mine, &["control", "list"]);
    assert!(
        row_of(&table, &ids[1]).contains(&lptr_daemon::format_unix_time(FIRST_LINK)),
        "the table form renders the same link time: {table}"
    );
    assert!(
        row_of(&table, &ids[0]).contains(&lptr_daemon::format_unix_time(SECOND_LINK)),
        "the table form renders the same link time: {table}"
    );
}

/// A stored name never reaches the terminal of `control list`.
///
/// The record of the first Point carries the escape character of a
/// terminal. It also carries an override of the writing direction, a
/// line break, and a Chinese character. The table prints the visible
/// form of that name on one line. No line carries a character that a
/// terminal runs. The time column starts at one terminal column in
/// every line. The
/// JSON form carries the name of the record.
///
/// Falsification: pass `row.name` to the cells in `format_link_table`
/// of `lptr/src/commands/link_table.rs`. The row assertion then goes
/// RED. Count the characters of a cell in `width_of` of
/// `lptr/src/commands/text.rs`. The column assertion then goes RED.
#[test]
fn lan_unsafe_stored_name_never_reaches_the_control_list() {
    let dirs = points(3);
    let (mine, first, second) = (dirs[0].path(), dirs[1].path(), dirs[2].path());
    let later = Markers {
        grant: None,
        link: Some(SECOND_LINK),
    };
    let ids = write_trust_named(
        mine,
        &[(first, LINK, UNSAFE_PEER_NAME), (second, later, "aa")],
    );
    let _service = ServiceProcess::start(mine);

    let table = run_table(mine, &["control", "list"]);
    assert_eq!(
        table.lines().count(),
        3,
        "the header and the two rows keep one line each: {table}"
    );
    let first_row = row_of(&table, &ids[0]);
    assert!(
        first_row.contains(VISIBLE_ROW_NAME),
        "the row must hold the visible name: {first_row}"
    );
    for character in UNSAFE_NAME_CHARACTERS {
        assert!(
            !table.contains(character),
            "no {character:?} reaches the table: {table}"
        );
    }

    let second_row = row_of(&table, &ids[1]);
    let header = table.lines().next().unwrap_or_default();
    let start = column_start_of(header, "SINCE");
    assert_eq!(
        column_start_of(first_row, &lptr_daemon::format_unix_time(FIRST_LINK)),
        start,
        "the wide name must keep the column of the time: {first_row}"
    );
    assert_eq!(
        column_start_of(second_row, &lptr_daemon::format_unix_time(SECOND_LINK)),
        start,
        "the narrow name must keep the column of the time: {second_row}"
    );

    let json = run_json(mine, &["control", "list", "--json"]);
    assert_eq!(
        entries_of(&json, &ids[0])[0]["name"],
        UNSAFE_PEER_NAME,
        "the JSON form carries the exact name: {json}"
    );
}
