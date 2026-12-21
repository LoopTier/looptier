//! Command-line cases of the stop of one process of a Point.
//!
//! Each case starts one Target and one Controller inside the test
//! process. The Controller runs one command on the Target, and the
//! owner of the Target ends it with `process stop`. The real `lptr`
//! binary carries every call over the IPC socket of the Target.
//!
//! One case stops the Service of the Target itself. That Target is a
//! real service process, because only such a process runs the stop
//! order of the Service.

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::services::{Fixture, Guard, Output, Service, WAIT_BOUND, wait_for_output};
use lptr::i18n::Catalog;
use lptr_identity::{DeviceId, SpkiDer};
use lptr_ipc::{CMD_PROCESS_STOP, IdParams, ProcessStopResult, decode_body, encode_body};
use lptr_transport::DiscoveredPoint;
use lptr_trust::store::{ControlLink, PeerRecord};

/// The command that a case starts on the Target.
const RUNNING_COMMAND: &str = "sleep 600";

/// The number of the signal that asks a process to end.
const SIGTERM_NUMBER: i64 = 15;

/// The number of the signal that ends a process.
const SIGKILL_NUMBER: i64 = 9;

/// The name of the signal that asks a process to end.
const SIGTERM_NAME: &str = "SIGTERM";

/// The name of the signal that ends a process.
const SIGKILL_NAME: &str = "SIGKILL";

/// The exit code of a command line whose command a signal ended.
const SIGNAL_EXIT_BASE: i32 = 128;

/// The grace between the two signals of one end.
const END_GRACE: Duration = Duration::from_secs(5);

/// The bound of the end of every process of the Service.
///
/// A process that keeps the first signal meets the second one after
/// the grace. The Service then reads the exit status and carries the
/// last message of the command out. This bound covers that work.
const PROCESS_END_BOUND: Duration = Duration::from_secs(6);

/// The room that a case gives one call of the command line.
///
/// The bound of the end belongs to the Target. The case measures the
/// whole call, and the start of the binary stands outside that end.
/// The case therefore adds this room and no more.
///
/// The simulation case
/// `lptr-daemon::process_sim::stop_trapped_process_sigkill_after_five_seconds`
/// measures the operation of the Service alone. That case holds the
/// end bound itself, with no room.
const CALL_MARGIN: Duration = Duration::from_millis(300);

/// The bound of the whole stop of the Service.
///
/// The end of the processes holds the stop for its own bound. The rest
/// of the shutdown order closes the Sessions, stops the discovery, and
/// closes the overlay stacks. An idle service takes about two seconds
/// for that work.
const SERVICE_STOP_BOUND: Duration = Duration::from_secs(12);

/// A user that this process is not.
///
/// The IPC socket admits the user of the Service alone. A call of
/// another user reaches no command.
const FOREIGN_UID: u32 = 99_999;

/// Load one message catalog for a case.
fn catalog(language: &str) -> Catalog {
    Catalog::load(&[language.parse().expect("a valid language tag")])
}

/// The identifier of the first row of the process table.
fn first_id(output: &Output) -> String {
    output
        .lines()
        .get(1)
        .and_then(|line| line.split_whitespace().next())
        .map(str::to_string)
        .unwrap_or_else(|| panic!("the table must hold one row: {}", output.stdout_text()))
}

/// Report whether one process of the operating system still runs.
fn process_lives(pid: i32) -> bool {
    // SAFETY: `kill` takes two numbers and touches no memory of this
    // process. Signal zero reaches no process.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// Report whether one process group still holds a process.
fn group_lives(pgid: i32) -> bool {
    // SAFETY: the rule of `process_lives` covers this call. A negative
    // first argument names the process group.
    unsafe { libc::kill(-pgid, 0) == 0 }
}

/// Wait until one process group of the operating system is gone.
async fn group_gone_within(pgid: i32, bound: Duration) -> bool {
    let deadline = Instant::now() + bound;
    while Instant::now() < deadline {
        if !group_lives(pgid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    !group_lives(pgid)
}

/// Wait until one process of the operating system is gone.
///
/// The answer is the time of the end, and nothing at the bound.
async fn process_gone_within(pid: i32, bound: Duration) -> Option<Duration> {
    let started = Instant::now();
    while started.elapsed() < bound {
        if !process_lives(pid) {
            return Some(started.elapsed());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    (!process_lives(pid)).then(|| started.elapsed())
}

/// Read the number that one command wrote into a file.
async fn wait_for_pid(path: &Path) -> i32 {
    let deadline = Instant::now() + WAIT_BOUND;
    while Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(path)
            && let Ok(pid) = text.trim().parse::<i32>()
        {
            return pid;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the command must write its process number to {path:?}");
}

/// The command text that writes its own number and then waits.
fn long_command(pid_file: &Path) -> String {
    format!("echo $$ > {}; exec {RUNNING_COMMAND}", pid_file.display())
}

/// The command text of a shell that keeps the first signal.
///
/// The shell ignores SIGTERM. Its loop starts a new command after
/// every signal, so the process group stays alive. Only the second
/// signal ends the group.
fn trapped_command(pid_file: &Path) -> String {
    format!(
        "trap '' TERM; echo $$ > {}; while true; do {RUNNING_COMMAND}; done",
        pid_file.display()
    )
}

/// The identifier and the process group of every entry of the table.
///
/// A command runs as a child of the session holder. Its shell leads its
/// own process group, so the process ID of the row names the group. The
/// call waits until every entry carries one.
async fn entry_groups(fixture: &Fixture) -> Vec<(String, i32)> {
    let deadline = Instant::now() + WAIT_BOUND;
    loop {
        let entries = fixture.target.daemon().processes().rows(None);
        let groups: Vec<(String, i32)> = entries
            .iter()
            .filter_map(|row| match row {
                lptr_daemon::ProcessRow::Holder(entry) => i32::try_from(entry.pid)
                    .ok()
                    .map(|pgid| (entry.id.clone(), pgid)),
            })
            .collect();
        if !entries.is_empty() && groups.len() == entries.len() {
            return groups;
        }
        assert!(
            Instant::now() < deadline,
            "every entry of the table must carry its process group"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The process group of the first entry of the table.
async fn first_group(fixture: &Fixture) -> i32 {
    entry_groups(fixture)
        .await
        .first()
        .map(|(_, pgid)| *pgid)
        .expect("the table must hold one entry")
}

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------

/// The stop ends a running command and the Controller reads the signal.
///
/// The owner of the Target reads the table and stops the row of the
/// command. The stop answers inside one second, and its line names the
/// process and the first signal. The entry leaves the table and the
/// process group is gone. The Controller reports 128 plus the number
/// of the signal.
///
/// Falsification: answer before the wait in `ProcessRegistry::stop`
/// (`lptr-daemon/src/process/registry.rs`). The stop then returns
/// while the process runs, and the assertion on the empty table goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_stop_ends_sleep_controller_exits_143() {
    let fixture = Fixture::start(1).await;
    let english = catalog("en");

    let running = fixture.start_exec(0, &["--", RUNNING_COMMAND]);
    fixture.wait_entries(1).await;
    let group = first_group(&fixture).await;
    assert!(group_lives(group), "the command of the Controller runs");

    let listed = fixture.target_run(&["process", "list"]).await;
    let id = first_id(&listed);

    let started = Instant::now();
    let stopped = fixture.target_run(&["process", "stop", &id]).await;
    let took = started.elapsed();

    assert_eq!(stopped.code, 0, "the stop must end with zero");
    assert!(
        stopped.stderr.is_empty(),
        "no error line: {}",
        stopped.stderr
    );
    assert_eq!(
        stopped.stdout_text().trim_end(),
        english.msg_process_stopped(&id, SIGTERM_NUMBER, SIGTERM_NAME),
        "the line names the process and the first signal"
    );
    assert!(
        took < Duration::from_secs(1),
        "a command that ends on the first signal answers inside one second: {took:?}"
    );
    assert!(
        fixture.target.daemon().processes().row(&id).is_none(),
        "the entry must leave the table"
    );
    assert!(
        group_gone_within(group, WAIT_BOUND).await,
        "no process of the command survives the stop"
    );

    let controller = wait_for_output(running).await;
    assert_eq!(
        controller.code,
        SIGNAL_EXIT_BASE + SIGTERM_NUMBER as i32,
        "the Controller reports 128 plus the number of the signal"
    );
    assert!(
        controller
            .stderr
            .contains(&english.msg_exec_ended_by_signal(SIGTERM_NUMBER, SIGTERM_NAME)),
        "the Controller names the signal of the end: {}",
        controller.stderr
    );
}

/// A command that keeps the first signal meets the second one.
///
/// The shell of the command ignores SIGTERM. The Target sends the
/// second signal five seconds later. The line of the stop names that
/// signal, and the Controller reports 137.
///
/// Falsification: answer `ProcessEnd::Signal { number: 15 }` in
/// `TerminalService::stop_child` (`lptr-daemon/src/process/terminal.rs`),
/// in place of the end that the holder reports. The line then names the
/// first signal and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_stop_trapped_controller_exits_137() {
    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = dir.path().join("trapped.pid");
    // The guard ends the trapped group on every path, a panic too.
    let _left = common::holders::PidFileGuard(vec![pid_file.clone()]);
    let fixture = Fixture::start(1).await;
    let english = catalog("en");

    let running = fixture.start_exec(0, &["--", &trapped_command(&pid_file)]);
    fixture.wait_entries(1).await;
    let shell = wait_for_pid(&pid_file).await;
    let group = first_group(&fixture).await;

    let listed = fixture.target_run(&["process", "list"]).await;
    let id = first_id(&listed);

    let started = Instant::now();
    let stopped = fixture.target_run(&["process", "stop", &id]).await;
    let took = started.elapsed();

    assert_eq!(stopped.code, 0, "the stop must end with zero");
    assert_eq!(
        stopped.stdout_text().trim_end(),
        english.msg_process_stopped(&id, SIGKILL_NUMBER, SIGKILL_NAME),
        "the line names the second signal"
    );
    assert!(
        took >= END_GRACE,
        "the second signal comes after the grace: {took:?}"
    );
    assert!(
        took < PROCESS_END_BOUND + CALL_MARGIN,
        "the trapped stop answers inside the bound of one end: {took:?}"
    );
    assert!(
        !process_lives(shell),
        "the shell of the command must be gone"
    );
    assert!(
        fixture.target.daemon().processes().row(&id).is_none(),
        "the entry must leave the table"
    );
    assert!(
        group_gone_within(group, WAIT_BOUND).await,
        "no process of the command survives the second signal"
    );

    let controller = wait_for_output(running).await;
    assert_eq!(
        controller.code,
        SIGNAL_EXIT_BASE + SIGKILL_NUMBER as i32,
        "the Controller reports 128 plus the number of the second signal"
    );
    assert!(
        controller
            .stderr
            .contains(&english.msg_exec_ended_by_signal(SIGKILL_NUMBER, SIGKILL_NAME)),
        "the Controller names the signal of the end: {}",
        controller.stderr
    );
}

/// A stop of an unknown identifier changes nothing.
///
/// The Target runs one command. A stop of another identifier prints
/// the not-found line, exits with one, and sends no signal. The
/// running entry stays in the table.
///
/// Falsification: answer the ok reply for a missing entry in
/// `handle_process_stop` (`lptr-daemon/src/router.rs`). The exit code
/// assertion then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_stop_unknown_id_exits_one() {
    let fixture = Fixture::start(1).await;
    let english = catalog("en");

    let running = fixture.start_exec(0, &["--", RUNNING_COMMAND]);
    fixture.wait_entries(1).await;
    let group = first_group(&fixture).await;
    let listed = fixture.target_run(&["process", "list"]).await;
    let id = first_id(&listed);

    let stopped = fixture.target_run(&["process", "stop", "00000000"]).await;

    assert_eq!(stopped.code, 1, "an unknown identifier exits with one");
    assert!(
        stopped
            .stderr
            .contains(&english.get("error-process-not-found")),
        "the line names the missing process: {}",
        stopped.stderr
    );
    assert!(
        stopped.stdout.is_empty(),
        "the refusal prints no stopped line: {}",
        stopped.stdout_text()
    );
    assert!(
        fixture.target.daemon().processes().row(&id).is_some(),
        "the running entry stays in the table"
    );
    assert_eq!(fixture.entry_count(), 1, "the table holds the one entry");
    assert!(group_lives(group), "the refusal sends no signal");

    // The case ends its command and waits for the table. No process
    // of this case survives it.
    fixture.end_commands(vec![running]).await;
    assert!(
        group_gone_within(group, WAIT_BOUND).await,
        "no process of the case survives it"
    );
}

/// A stop of an ended identifier changes nothing.
///
/// One command of the Controller ends, and its entry leaves the table.
/// A stop of that identifier prints the not-found line and exits with
/// one. The second command of the case keeps its entry and its
/// process.
///
/// Falsification: answer a signal end for an ID that no row holds in
/// `ProcessRegistry::stop` (`lptr-daemon/src/process/registry.rs`). The
/// stop then ends with zero and the case goes RED. Drop the
/// `mirror_remove` call of the `ChildRemoved` arm of `run_feed`
/// (`lptr-daemon/src/process/mirror.rs`). The wait for one row then goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_stop_ended_id_exits_one() {
    let fixture = Fixture::start(2).await;
    let english = catalog("en");

    let mut first = fixture.start_exec(0, &["--", RUNNING_COMMAND]);
    fixture.wait_entries(1).await;
    let ended_id = first_id(&fixture.target_run(&["process", "list"]).await);
    let second = fixture.start_exec(1, &["--", RUNNING_COMMAND]);
    fixture.wait_entries(2).await;
    let other_group = entry_groups(&fixture)
        .await
        .into_iter()
        .find(|(id, _)| *id != ended_id)
        .map(|(_, pgid)| pgid)
        .expect("the second entry must carry its process group");

    // The first command ends, so its entry leaves the table.
    first.end();
    fixture.wait_entries(1).await;

    let stopped = fixture.target_run(&["process", "stop", &ended_id]).await;

    assert_eq!(stopped.code, 1, "an ended identifier exits with one");
    assert!(
        stopped
            .stderr
            .contains(&english.get("error-process-not-found")),
        "the line names the missing process: {}",
        stopped.stderr
    );
    assert_eq!(
        fixture.entry_count(),
        1,
        "the other command keeps its entry"
    );
    assert!(group_lives(other_group), "the refusal sends no signal");

    // The case ends its command and waits for the table. No process
    // of this case survives it.
    fixture.end_commands(vec![second]).await;
    assert!(
        group_gone_within(other_group, WAIT_BOUND).await,
        "no process of the case survives it"
    );
}

/// Any process of the same user stops a process.
///
/// A plain IPC client of this user sends the stop and reads the
/// identifier and the number of the signal. A call of another user
/// reaches no command of the Service, and the running entry of that
/// call stays.
///
/// Falsification: drop `CMD_PROCESS_STOP` from `REQUEST_KINDS`
/// (`lptr-ipc/src/lib.rs`) and its arm of `route`
/// (`lptr-daemon/src/router.rs`). The plain client then reads the
/// unknown-command error and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_stop_from_other_same_user_process_works() {
    let fixture = Fixture::start(1).await;

    let running = fixture.start_exec(0, &["--", RUNNING_COMMAND]);
    fixture.wait_entries(1).await;
    let group = first_group(&fixture).await;
    let id = first_id(&fixture.target_run(&["process", "list"]).await);
    let params = encode_body(&IdParams { id: id.clone() }).expect("the parameters must encode");

    // A process of another user reaches no command. The socket of that
    // call carries the Service of the Target behind a foreign user.
    let other = tempfile::TempDir::new().expect("the data directory must exist");
    lptr_daemon::ipc_server::ensure_dir_permissions(other.path())
        .expect("the data directory permissions must apply");
    let listener = lptr_daemon::ipc_server::bind_ipc_socket(other.path())
        .expect("the second socket must bind");
    let server =
        lptr_daemon::ipc_server::IpcServer::new(Arc::clone(fixture.target.daemon()), FOREIGN_UID);
    let accept = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            server.handle_connection(stream).await;
        }
    });
    let refused = lptr::client::call_with_params(other.path(), CMD_PROCESS_STOP, &params).await;
    accept.abort();
    lptr_daemon::ipc_server::remove_socket(other.path());

    assert!(
        refused.is_err(),
        "the call of another user must reach no command"
    );
    assert!(
        fixture.target.daemon().processes().row(&id).is_some(),
        "the refused call leaves the entry"
    );
    assert!(group_lives(group), "the refused call sends no signal");

    // The client of this user runs the same command over the socket of
    // the Target.
    let body = lptr::client::call_with_params(fixture.target.dir(), CMD_PROCESS_STOP, &params)
        .await
        .expect("the call of this user must pass")
        .expect("the reply must carry a body");
    let result: ProcessStopResult = decode_body(&body).expect("the reply must decode");

    assert_eq!(result.id, id, "the reply names the process");
    assert_eq!(
        result.end,
        lptr_ipc::ProcessEnd::Signal {
            number: SIGTERM_NUMBER as i32
        },
        "the reply carries the number of the first signal"
    );
    assert!(
        fixture.target.daemon().processes().row(&id).is_none(),
        "the entry must leave the table"
    );
    assert!(
        group_gone_within(group, WAIT_BOUND).await,
        "no process of the command survives the stop"
    );

    let controller = wait_for_output(running).await;
    assert_eq!(
        controller.code,
        SIGNAL_EXIT_BASE + SIGTERM_NUMBER as i32,
        "the Controller reports the end of its command"
    );
}

/// Every line of the stop comes from the catalog.
///
/// The case runs the stop and its error under a Japanese locale. Each
/// line is the text of the Japanese catalog, and the sixteen catalogs
/// hold the key of the stopped line.
///
/// The second command of the case keeps the first signal. Its row
/// therefore carries the ending state while the stop runs. The case
/// reads the word of that state from the Japanese catalog.
///
/// Falsification: print a fixed English line in
/// `print_process_stopped` (`lptr/src/commands/process.rs`). The
/// assertion on the stopped line then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_stop_lines_localized() {
    let fixture = Fixture::start(1).await;
    let japanese = catalog("ja");

    let running = fixture.start_exec(0, &["--", RUNNING_COMMAND]);
    fixture.wait_entries(1).await;
    let group = first_group(&fixture).await;
    let id = first_id(&fixture.target_run(&["process", "list"]).await);

    let missing = fixture
        .target_run_in_locale("ja_JP.UTF-8", &["process", "stop", "00000000"])
        .await;
    assert_eq!(missing.code, 1, "an unknown identifier exits with one");
    assert!(
        missing
            .stderr
            .contains(&japanese.get("error-process-not-found")),
        "the error line comes from the Japanese catalog: {}",
        missing.stderr
    );

    let stopped = fixture
        .target_run_in_locale("ja_JP.UTF-8", &["process", "stop", &id])
        .await;
    assert_eq!(stopped.code, 0, "the stop must end with zero");
    assert_eq!(
        stopped.stdout_text().trim_end(),
        japanese.msg_process_stopped(&id, SIGTERM_NUMBER, SIGTERM_NAME),
        "the stopped line comes from the Japanese catalog"
    );

    // Every catalog of the sixteen locales holds the key of the line.
    let locales = Path::new(env!("CARGO_MANIFEST_DIR")).join("locales");
    let mut counted = 0;
    for folder in std::fs::read_dir(&locales).expect("the locale folder must read") {
        let path = folder
            .expect("the locale entry must read")
            .path()
            .join("lptr.ftl");
        let content = std::fs::read_to_string(&path).expect("the catalog must read");
        assert!(
            lptr::i18n::catalog_keys(&content).contains("msg-process-stopped"),
            "{} must hold the key of the stopped line",
            path.display()
        );
        counted += 1;
    }
    assert_eq!(counted, 16, "the command line holds sixteen catalogs");

    assert!(
        group_gone_within(group, WAIT_BOUND).await,
        "no process of the command survives the stop"
    );
    let controller = wait_for_output(running).await;
    assert_eq!(
        controller.code,
        SIGNAL_EXIT_BASE + SIGTERM_NUMBER as i32,
        "the Controller reports the end of its command"
    );

    // A command that keeps the first signal holds its entry in the
    // ending state. The row of that entry carries the word of the
    // Japanese catalog while the stop runs.
    let files = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = files.path().join("trapped.pid");
    let _left = common::holders::PidFileGuard(vec![pid_file.clone()]);
    let trapped = fixture.start_exec(0, &["--", &trapped_command(&pid_file)]);
    fixture.wait_entries(1).await;
    wait_for_pid(&pid_file).await;
    let trapped_group = first_group(&fixture).await;
    let trapped_id = first_id(&fixture.target_run(&["process", "list"]).await);

    let ending_word = japanese.process_state_word("ending");
    let stop_arguments = ["process", "stop", trapped_id.as_str()];
    let stop = fixture.target_run_in_locale("ja_JP.UTF-8", &stop_arguments);
    let watch = async {
        let deadline = Instant::now() + END_GRACE;
        loop {
            let listed = fixture
                .target_run_in_locale("ja_JP.UTF-8", &["process", "list"])
                .await;
            let row = listed.lines().get(1).cloned().unwrap_or_default();
            if row.contains(&ending_word) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let (stopped, saw_ending) = tokio::join!(stop, watch);

    assert!(
        saw_ending,
        "the row of the command carries the ending word {ending_word} while the stop runs"
    );
    assert_ne!(ending_word, "ending", "the word comes from the catalog");
    assert_eq!(stopped.code, 0, "the second stop must end with zero");
    assert_eq!(
        stopped.stdout_text().trim_end(),
        japanese.msg_process_stopped(&trapped_id, SIGKILL_NUMBER, SIGKILL_NAME),
        "the line of the second signal comes from the Japanese catalog"
    );
    assert!(
        group_gone_within(trapped_group, WAIT_BOUND).await,
        "no process of the second command survives the stop"
    );
    let controller = wait_for_output(trapped).await;
    assert_eq!(
        controller.code,
        SIGNAL_EXIT_BASE + SIGKILL_NUMBER as i32,
        "the Controller reports the second signal"
    );
}

/// The stop of the Service leaves no child behind.
///
/// The Target of this case is a real service process. Two commands run
/// on it, and one of them keeps the first signal. The person stops the
/// service with SIGTERM. The first command ends inside the grace, and
/// the second one meets the second signal. The service then exits with
/// zero inside its bound.
///
/// Falsification: let `watch_controller` of the holder
/// (`lptr-cap-terminal/src/holder/job.rs`) ask for no end. The two
/// commands then survive the service and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_service_stop_leaves_no_child() {
    use common::seeded::{Markers, identity_id};

    let files = tempfile::TempDir::new().expect("the directory must exist");
    let target_dir = tempfile::TempDir::new().expect("the target directory must exist");
    // The session holder of the Target runs the commands and outlives the
    // Service. The guard ends it with the case.
    let _holder = common::holders::HolderGuard {
        data_dir: target_dir.path().to_path_buf(),
    };
    let mut controller = Service::start();

    // The Target writes its own identity on its first start.
    {
        let _first = common::ServiceProcess::start(target_dir.path());
    }
    let (target_id, target_key) = identity_id(target_dir.path());
    common::seeded::write_trust(
        target_dir.path(),
        &[(
            controller.dir(),
            Markers {
                grant: Some(1_789_000_000),
                link: None,
            },
        )],
    );
    let mut target = common::ServiceProcess::start(target_dir.path());

    // The Controller reaches the Target on the loopback address.
    let spki = SpkiDer::from(
        data_encoding::BASE64
            .decode(target_key.as_bytes())
            .expect("the public key must be base64"),
    );
    let device = DeviceId::parse(&target_id).expect("the Device ID must parse");
    controller
        .daemon()
        .trust_store()
        .lock()
        .expect("the trust store lock must hold")
        .insert(PeerRecord {
            device_id: device.clone(),
            public_key_spki: spki,
            display_name: "peer".to_string(),
            linked_at: 1000,
            last_seen: 1000,
            control_grant: None,
            control_link: Some(ControlLink { since: 1000 }),
        })
        .expect("the record must be written");
    controller
        .daemon()
        .discovery_cache()
        .lock()
        .expect("the discovery cache lock must hold")
        .insert(DiscoveredPoint {
            device_id: device,
            addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            port: target.port,
            target_capable: true,
            seen_at: Instant::now(),
        });
    controller.serve_ipc();

    // Two commands of the Controller run on the Target.
    let quiet_file = files.path().join("quiet.pid");
    let trapped_file = files.path().join("trapped.pid");
    let _left = common::holders::PidFileGuard(vec![quiet_file.clone(), trapped_file.clone()]);
    let prefix = target_id[..12].to_string();
    let spawn = |command: String| {
        let mut call = Fixture::command(controller.dir(), "C");
        call.args(["terminal", "exec", &prefix, "--", &command]);
        Guard::new(call.spawn().expect("the lptr binary must start"))
    };
    let quiet = spawn(long_command(&quiet_file));
    let trapped = spawn(trapped_command(&trapped_file));
    let quiet_pid = wait_for_pid(&quiet_file).await;
    let trapped_pid = wait_for_pid(&trapped_file).await;

    // The person stops the service of the Target.
    let started = Instant::now();
    let watch_quiet = tokio::spawn(process_gone_within(quiet_pid, SERVICE_STOP_BOUND));
    let watch_trapped = tokio::spawn(process_gone_within(trapped_pid, SERVICE_STOP_BOUND));
    let capture = tokio::task::spawn_blocking(move || target.stop_and_collect())
        .await
        .expect("the stop task must not panic");
    let stop_took = started.elapsed();
    let quiet_gone = watch_quiet.await.expect("the watch must not panic");
    let trapped_gone = watch_trapped.await.expect("the watch must not panic");

    assert_eq!(
        capture.status.code(),
        Some(0),
        "the service exits with zero"
    );
    assert!(
        stop_took < SERVICE_STOP_BOUND,
        "the service exits inside the bound of the whole stop: {stop_took:?}"
    );
    let quiet_gone = quiet_gone.expect("the first command must not survive the service");
    let trapped_gone = trapped_gone.expect("the second command must not survive the service");
    assert!(
        quiet_gone < END_GRACE,
        "the first command ends on the first signal: {quiet_gone:?}"
    );
    assert!(
        trapped_gone >= END_GRACE,
        "the second command ends on the second signal: {trapped_gone:?}"
    );
    assert!(
        trapped_gone < PROCESS_END_BOUND,
        "the end of every process runs inside its bound: {trapped_gone:?}"
    );

    let first = wait_for_output(quiet).await;
    let second = wait_for_output(trapped).await;
    assert_ne!(first.code, 0, "the first command line reports the end");
    assert_ne!(second.code, 0, "the second command line reports the end");
}

/// Run one `lptr` command against a data directory and collect the output.
async fn run_in(dir: &Path, arguments: &[&str]) -> Output {
    let mut command = Fixture::command(dir, "C");
    command.args(arguments);
    wait_for_output(Guard::new(
        command.spawn().expect("the lptr binary must start"),
    ))
    .await
}

/// The `processes` array of a JSON process list that passed.
fn process_rows(output: &Output) -> Vec<serde_json::Value> {
    assert_eq!(output.code, 0, "the list must pass: {}", output.stderr);
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("the list must be JSON");
    json["processes"]
        .as_array()
        .expect("the list holds processes")
        .clone()
}

/// The terminal sessions of the holder stand in the registry, and the
/// stop of each names how its shell ended.
///
/// The Target is a real `lptr service run` process without local discovery.
/// The Controller starts three sessions. Each one runs a script shell that
/// never reads the terminal. The first sets no trap, so SIGHUP ends it. The
/// second exits with code 7 on SIGHUP. The third ignores SIGHUP. `process list` on the Target shows one entry of
/// the terminal kind per session. Its ID is the session ID. It names the
/// creator, the shell PID, the shell as the command, and the start directory.
/// It holds no `session` field. An asynchronous exec child of the first
/// session gets one entry too. The entry names its own ID, the calling
/// Controller, the command, and the directory of the pane shell. It also
/// names its PID, and the `session` field holds the session ID. `process show` gives the same entry. After a stop
/// and a start of the Service the list holds the same rows, the child
/// included. `process stop` of the child entry ends it by the group rule
/// and names signal 15. A second child exits with 9 on SIGTERM: its stop
/// names the own code 9. A third child exits by itself with 4 at the
/// instant of its stop. The test hook of the holder makes that race. Its
/// stop names the
/// own code 4, not a signal. Each stopped child leaves the list. `process
/// stop` of each session entry then names its end. The ends are signal 1,
/// the own code 7, and the shell that still runs as process N. No line of
/// a session names signal 15. The sessions leave the list, and the shell
/// of the third one runs on.
///
/// Falsification: let `ProcessRegistry::rows` leave the mirror out. The
/// list then holds no entry, and the first count assertion goes RED. Let
/// the start of a mirror feed read no children (`read_children` in
/// `lptr-daemon/src/process/mirror.rs`). The list after the restart then
/// lacks the child, and the restart assertion goes RED. Let
/// `ProcessRegistry::stop` send a child to the session stop of the holder.
/// The child stop then names no process, and its assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_session_entry_results() {
    use common::holders::{HolderGuard, alive, send_signal, wait_until};
    use common::seeded::{Markers, identity_id, write_trust_named};

    let english = catalog("en");
    let mut controller = Service::start();
    controller.serve_ipc();
    let target_dir = tempfile::TempDir::new().expect("the data directory must exist");
    let _guard = HolderGuard {
        data_dir: target_dir.path().to_path_buf(),
    };
    common::write_identity(target_dir.path());
    write_trust_named(
        target_dir.path(),
        &[(
            controller.dir(),
            Markers {
                grant: Some(1_789_000_000),
                link: None,
            },
            "desk",
        )],
    );
    let work = tempfile::TempDir::new().expect("the work directory must exist");
    // While this file exists, a child stop of the holder waits for the
    // own end of the child first.
    let late_marker = work.path().join("late-stop");
    let late_var = lptr_cap_terminal::holder::CHILD_STOP_LATE_VAR;
    let mut target = common::ServiceProcess::builder(target_dir.path())
        .without_local_discovery()
        .env(late_var, &late_marker.display().to_string())
        .start();
    controller.seed_peer_process(target_dir.path(), "target", target.port);
    let (target_id, _) = identity_id(target_dir.path());
    let prefix = target_id[..12].to_string();

    let cwd = work.path().display().to_string();
    let shell = |name: &str, body: &str| {
        use std::os::unix::fs::PermissionsExt;
        let path = work.path().join(name);
        std::fs::write(
            &path,
            format!("#!/bin/sh\n{body}\nwhile :; do sleep 1; done\n"),
        )
        .expect("the script must be written");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("the script must run");
        path.display().to_string()
    };
    // The plain shell keeps the default action of SIGHUP. An interactive
    // shell could read the end of its input first and exit with code 0.
    // The exec children of the session run as `<shell> -c <command>`, so
    // the script gives such a call to `/bin/sh`.
    let plain = shell("plain-shell", r#"[ "$1" = -c ] && exec /bin/sh -c "$2""#);
    let coded = shell("coded-shell", "trap 'exit 7' HUP");
    // The shell that ignores SIGHUP outlives its stop. It writes its
    // process ID at its start, and the guard ends it with the case.
    let deaf_pid_file = work.path().join("deaf.pid");
    let _left = common::holders::PidFileGuard(vec![deaf_pid_file.clone()]);
    let deaf = shell(
        "deaf-shell",
        &format!("trap '' HUP\necho $$ > '{}'", deaf_pid_file.display()),
    );
    let sessions = [
        ("plain", plain.as_str()),
        ("coded", &coded),
        ("deaf", &deaf),
    ];
    for (name, shell) in sessions {
        let started = run_in(
            controller.dir(),
            &[
                "terminal", "new", &prefix, "-d", "--name", name, "--shell", shell, "--cwd", &cwd,
            ],
        )
        .await;
        assert_eq!(started.code, 0, "the start must pass: {}", started.stderr);
    }
    let listed = run_in(controller.dir(), &["terminal", "list", &prefix, "--json"]).await;
    assert_eq!(listed.code, 0, "the list must pass: {}", listed.stderr);
    let listed: serde_json::Value =
        serde_json::from_slice(&listed.stdout).expect("the list must be JSON");
    let session = |name: &str| -> (String, i64) {
        let row = listed["sessions"]
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["name"] == name))
            .unwrap_or_else(|| panic!("the session {name} must run"));
        (
            row["id"].as_str().unwrap_or_default().to_string(),
            row["shell_pid"].as_i64().unwrap_or_default(),
        )
    };

    let queued = run_in(
        controller.dir(),
        &[
            "terminal",
            "exec",
            &prefix,
            "--session",
            "plain",
            "--async",
            "--",
            "sleep",
            "600",
        ],
    )
    .await;
    assert_eq!(queued.code, 0, "the child must start: {}", queued.stderr);
    assert_eq!(queued.stdout_text(), "plain:1\n");
    // The feed of the holder brings the child to the registry.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let rows = loop {
        let rows = process_rows(&run_in(target_dir.path(), &["process", "list", "--json"]).await);
        if rows.len() == 4 || std::time::Instant::now() >= deadline {
            break rows;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(
        rows.len(),
        4,
        "one entry per session and per child: {rows:?}"
    );
    let child = &rows[3];
    let (plain_id, _) = session("plain");
    assert_eq!(
        child["session"],
        plain_id.as_str(),
        "the session of the child"
    );
    assert_eq!(child["kind"], "terminal");
    assert_eq!(child["controller_short_id"], controller.short_id());
    assert_eq!(child["command"], "sleep 600", "the command text");
    // The kernel reports the canonical path of the directory. On macOS
    // the temporary directory stands behind a link.
    let canonical = |path: &str| std::fs::canonicalize(path).expect("the path must resolve");
    assert_eq!(
        canonical(child["cwd"].as_str().unwrap_or_default()),
        canonical(&cwd),
        "the directory of the pane shell"
    );
    assert_eq!(child["state"], "running");
    let child_id = child["id"]
        .as_str()
        .expect("the child has an ID")
        .to_string();
    assert_ne!(child_id, plain_id, "the child has an ID of its own");
    let child_pid = i32::try_from(child["pid"].as_i64().expect("the child has a PID"))
        .expect("the pid must fit");
    assert!(alive(child_pid), "the child runs");
    let child_shown = run_in(target_dir.path(), &["process", "show", &child_id, "--json"]).await;
    let child_shown: serde_json::Value =
        serde_json::from_slice(&child_shown.stdout).expect("the show must be JSON");
    assert_eq!(&child_shown, child, "the show gives the entry of the child");
    for (index, (name, shell)) in sessions.iter().enumerate() {
        let (id, pid) = session(name);
        let row = &rows[index];
        assert_eq!(row["id"], id.as_str(), "the entry ID is the session ID");
        assert_eq!(row["kind"], "terminal");
        assert_eq!(
            row["controller_short_id"],
            controller.short_id(),
            "the creator"
        );
        assert_eq!(row["controller_name"], "desk", "the name of the creator");
        assert_eq!(row["pid"], pid, "the shell PID");
        assert_eq!(row["command"], *shell, "the shell is the command");
        assert_eq!(row["cwd"], cwd.as_str(), "the start directory");
        assert_eq!(row["state"], "running");
        assert!(
            row["session"].is_null(),
            "a session entry holds no session field"
        );
    }
    let (deaf_id, deaf_pid) = session("deaf");
    let deaf_pid = i32::try_from(deaf_pid).expect("the pid must fit");
    let shown = run_in(target_dir.path(), &["process", "show", &deaf_id, "--json"]).await;
    assert_eq!(shown.code, 0, "the show must pass: {}", shown.stderr);
    let shown: serde_json::Value =
        serde_json::from_slice(&shown.stdout).expect("the show must be JSON");
    assert_eq!(shown, rows[2], "the show gives the entry of the list");

    // The stop of the Service: SIGINT, as Ctrl-C sends it.
    send_signal(target.pid(), libc::SIGINT);
    assert!(
        target.wait(Duration::from_secs(20)).is_some(),
        "the Service must stop on SIGINT"
    );
    let target_again = common::ServiceProcess::builder(target_dir.path())
        .without_local_discovery()
        .env(late_var, &late_marker.display().to_string())
        .start();
    let again = process_rows(&run_in(target_dir.path(), &["process", "list", "--json"]).await);
    assert_eq!(again, rows, "the same rows after the restart");
    // The restarted Service can listen on another port.
    controller.seed_peer_process(target_dir.path(), "target", target_again.port);

    // The stop of a child entry names the true end of the child.
    let queue_child = |command: &'static str| {
        let (dir, prefix) = (controller.dir().to_path_buf(), prefix.clone());
        async move {
            let queued = run_in(
                &dir,
                &[
                    "terminal",
                    "exec",
                    &prefix,
                    "--session",
                    "plain",
                    "--async",
                    "--",
                    command,
                ],
            )
            .await;
            assert_eq!(queued.code, 0, "the child must start: {}", queued.stderr);
        }
    };
    let child_row = |command: &'static str| {
        let dir = target_dir.path().to_path_buf();
        async move {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                let rows = process_rows(&run_in(&dir, &["process", "list", "--json"]).await);
                if let Some(row) = rows.iter().find(|row| row["command"] == command) {
                    return row["id"].as_str().unwrap_or_default().to_string();
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "the list must show {command}: {rows:?}"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    };
    let stop_line = |id: String| {
        let dir = target_dir.path().to_path_buf();
        async move {
            let stopped = run_in(&dir, &["process", "stop", &id]).await;
            assert_eq!(stopped.code, 0, "the stop must pass: {}", stopped.stderr);
            stopped.stdout_text().trim_end().to_string()
        }
    };
    assert_eq!(
        stop_line(child_id.clone()).await,
        english.msg_process_stopped(&child_id, 15, SIGTERM_NAME),
        "the stop of the child names the signal of the group rule"
    );
    assert!(!alive(child_pid), "the child ended");
    let trapped = "trap 'exit 9' TERM; while :; do sleep 0.1; done";
    queue_child(trapped).await;
    let trapped_id = child_row(trapped).await;
    // The shell sets its trap before the stop.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        stop_line(trapped_id.clone()).await,
        english.msg_process_exited(&trapped_id, 9),
        "the stop names the own code of a child that ends on SIGTERM"
    );
    let racing = "sleep 2; exit 4";
    queue_child(racing).await;
    let racing_id = child_row(racing).await;
    std::fs::write(&late_marker, b"").expect("the marker must be written");
    let racing_line = stop_line(racing_id.clone()).await;
    std::fs::remove_file(&late_marker).expect("the marker must go");
    assert_eq!(
        racing_line,
        english.msg_process_exited(&racing_id, 4),
        "a child that exits at the instant of its stop names its own code"
    );
    let left = process_rows(&run_in(target_dir.path(), &["process", "list", "--json"]).await);
    assert_eq!(
        left.iter().filter(|row| !row["session"].is_null()).count(),
        0,
        "every stopped child left the list: {left:?}"
    );

    let stops = [
        (
            "plain",
            english.msg_process_stopped(&session("plain").0, 1, "SIGHUP"),
        ),
        ("coded", english.msg_process_exited(&session("coded").0, 7)),
        (
            "deaf",
            english.msg_process_still_running(&deaf_id, deaf_pid.unsigned_abs()),
        ),
    ];
    for (name, line) in stops {
        let stopped = run_in(target_dir.path(), &["process", "stop", &session(name).0]).await;
        assert_eq!(
            stopped.code, 0,
            "the stop of {name} must pass: {}",
            stopped.stderr
        );
        let text = stopped.stdout_text();
        assert_eq!(text.trim_end(), line, "the stop of {name} names its end");
        assert!(
            !text.contains(SIGTERM_NAME),
            "no fallback to signal 15: {text}"
        );
    }
    assert!(alive(deaf_pid), "the shell that ignores SIGHUP runs on");
    let after = process_rows(&run_in(target_dir.path(), &["process", "list", "--json"]).await);
    assert!(
        after.is_empty(),
        "the stopped sessions leave the list: {after:?}"
    );

    // The case ends the shell that it left behind, with its group.
    drop(_left);
    assert!(
        wait_until(Duration::from_secs(10), || !alive(deaf_pid)),
        "the case leaves no shell behind"
    );
}
