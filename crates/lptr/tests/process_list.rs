//! Command-line cases of the process table of a Point.
//!
//! Each case starts one Target and one or more Controllers inside the
//! test process. A Controller runs one command on the Target, and the
//! Target then holds one registry entry per command. The real `lptr`
//! binary reads that registry over the IPC socket of the Target.

mod common;

use std::io::Read;
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use common::services::{Fixture, Guard, Output};
use lptr::i18n::Catalog;

/// The command that a running case starts on the Target.
const RUNNING_COMMAND: &str = "sleep 600";

/// The room that a case gives the exit of a command line.
///
/// The Target drops the entry of a command after the Controller can
/// read the end of that command. A case reads the two events from the
/// outside, so it adds this room and no more.
const EXIT_MARGIN: Duration = Duration::from_millis(500);

/// Load one message catalog for a case.
fn catalog(language: &str) -> Catalog {
    Catalog::load(&[language.parse().expect("a valid language tag")])
}

/// The cells of one table row or of one table header.
///
/// The table separates two columns with two spaces, and it pads every
/// column but the last. A cell therefore ends at the first group of
/// two spaces.
fn cells(line: &str) -> Vec<String> {
    line.trim_end_matches('\r')
        .split("  ")
        .map(str::trim)
        .filter(|cell| !cell.is_empty())
        .map(str::to_string)
        .collect()
}

/// The rows of one table, without the header line.
fn rows(output: &Output) -> Vec<Vec<String>> {
    output
        .lines()
        .iter()
        .skip(1)
        .map(|line| cells(line))
        .collect()
}

/// Whether one text carries the time form of the point table.
///
/// The form is the date, the time in hours and minutes, and the UTC
/// word, as `point discover` prints it.
fn is_point_time(text: &str) -> bool {
    let mut parts = text.split(' ');
    let (Some(date), Some(clock), Some(zone), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let date_shape: Vec<usize> = date.split('-').map(str::len).collect();
    let clock_shape: Vec<usize> = clock.split(':').map(str::len).collect();
    zone == "UTC"
        && date_shape == vec![4, 2, 2]
        && clock_shape == vec![2, 2]
        && date.chars().filter(char::is_ascii_digit).count() == 8
        && clock.chars().filter(char::is_ascii_digit).count() == 4
}

/// The identifier of the first row of a table.
fn first_id(output: &Output) -> String {
    rows(output)
        .first()
        .and_then(|row| row.first().cloned())
        .unwrap_or_else(|| panic!("the table must hold one row: {}", output.stdout_text()))
}

/// Run one `lptr` command with its output on a pseudo-terminal.
///
/// `columns` is the width that the terminal reports. A width of zero
/// reports no size, so the command reads the `COLUMNS` variable.
/// `env_columns` sets that variable when the case names one.
///
/// The answer is every line of the output, without the carriage
/// return of the terminal.
fn run_on_pty(dir: &Path, columns: u16, env_columns: Option<&str>, args: &[&str]) -> Vec<String> {
    run_on_pty_in_locale(dir, "C", columns, env_columns, args)
}

/// Run one `lptr` command on a pseudo-terminal under one locale.
///
/// The rule of [`run_on_pty`] covers every other argument.
fn run_on_pty_in_locale(
    dir: &Path,
    locale: &str,
    columns: u16,
    env_columns: Option<&str>,
    args: &[&str],
) -> Vec<String> {
    let mut primary_fd: libc::c_int = -1;
    let mut secondary_fd: libc::c_int = -1;
    let mut size = libc::winsize {
        ws_row: 40,
        ws_col: columns,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: the call opens one pseudo-terminal. It writes the two
    // descriptors into the two values of this frame and reads the
    // window size of the third. The two null pointers stand for the
    // name and the terminal settings, which this case does not need.
    // The two mutable pointers serve both systems. One system takes
    // the window size as a mutable pointer. The other one takes a
    // pointer that the call never writes.
    let answer = unsafe {
        libc::openpty(
            &raw mut primary_fd,
            &raw mut secondary_fd,
            std::ptr::null_mut(),
            std::ptr::null_mut::<libc::termios>(),
            &raw mut size,
        )
    };
    assert_eq!(answer, 0, "the pseudo-terminal must open");
    // SAFETY: `openpty` answered zero, so each value holds one open
    // descriptor of this process. The owner closes it once.
    let mut primary = unsafe { std::fs::File::from(OwnedFd::from_raw_fd(primary_fd)) };
    // SAFETY: the same answer covers the second descriptor.
    let secondary = unsafe { OwnedFd::from_raw_fd(secondary_fd) };

    let mut child = {
        let mut command = Fixture::command(dir, locale);
        command.args(args);
        if let Some(value) = env_columns {
            command.env("COLUMNS", value);
        }
        command.stdout(Stdio::from(secondary));
        command.spawn().expect("the lptr binary must start")
    };

    // The command holds the other end of the terminal. The read ends
    // with the command, and the terminal then reports an error.
    let mut text = String::new();
    let mut block = [0u8; 4096];
    loop {
        match primary.read(&mut block) {
            Ok(0) | Err(_) => break,
            Ok(read) => text.push_str(&String::from_utf8_lossy(&block[..read])),
        }
    }
    let status = child.wait().expect("the command must end");
    assert_eq!(status.code(), Some(0), "the command must end with zero");
    text.lines()
        .map(|line| line.trim_end_matches('\r').to_string())
        .collect()
}

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------

/// Two Controllers give two rows with every field.
///
/// Each Controller runs one command on the Target. The rows come in
/// start order, and each row names its Controller. The header holds
/// the six column words of the catalog.
///
/// Falsification: sort the rows by the reverse rank in
/// `ProcessRegistry::rows` (`lptr-daemon/src/process/registry.rs`). The
/// order assertion then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_two_controllers_two_rows() {
    let fixture = Fixture::start(2).await;
    let cat = catalog("en");

    let first = fixture.start_exec(0, &["--", RUNNING_COMMAND]);
    fixture.wait_entries(1).await;
    let second = fixture.start_exec(1, &["--", RUNNING_COMMAND]);
    fixture.wait_entries(2).await;

    let output = fixture.target_run(&["process", "list"]).await;
    assert_eq!(output.code, 0, "the list must end with zero");
    assert!(output.stderr.is_empty(), "no error line: {}", output.stderr);

    let lines = output.lines();
    assert_eq!(lines.len(), 3, "one header and two rows: {lines:?}");
    for word in [
        cat.header_id(),
        cat.get("header-type"),
        cat.header_controller(),
        cat.header_started(),
        cat.get("header-state"),
        cat.header_command(),
    ] {
        assert!(
            lines[0].contains(&word),
            "the header must hold {word}: {}",
            lines[0]
        );
    }

    let table = rows(&output);
    let names = [
        fixture.controllers[0].short_id(),
        fixture.controllers[1].short_id(),
    ];
    for (index, row) in table.iter().enumerate() {
        assert_eq!(row.len(), 6, "every row holds six cells: {row:?}");
        assert_eq!(row[0].len(), 8, "the identifier holds eight characters");
        assert!(
            row[0].chars().all(|c| c.is_ascii_hexdigit()),
            "the identifier holds hex: {}",
            row[0]
        );
        assert_eq!(row[1], "terminal", "the kind of a command");
        assert_eq!(
            row[2], names[index],
            "the row names the Controller that asked"
        );
        assert!(
            is_point_time(&row[3]),
            "the start time carries the time form of the point table: {}",
            row[3]
        );
        assert_eq!(row[4], "running", "the command runs");
        assert_eq!(row[5], RUNNING_COMMAND, "the row holds the command text");
    }

    // The order of the rows follows the two registrations.
    let entries = fixture.target.daemon().processes().rows(None);
    assert_eq!(entries.len(), 2, "the registry holds one entry per command");
    assert_eq!(
        vec![table[0][0].clone(), table[1][0].clone()],
        vec![entries[0].id().to_string(), entries[1].id().to_string()],
        "the rows come in start order"
    );
    assert_eq!(
        table[0][3],
        lptr_daemon::format_unix_time(match &entries[0] {
            lptr_daemon::ProcessRow::Holder(entry) => entry.started_at,
        }),
        "the start time of the row is the start time of the entry"
    );

    // The case ends its command and waits for the table. No
    // process of this case survives it.
    fixture.end_commands(vec![first, second]).await;
}

/// A Target without a command prints the catalog message.
///
/// Falsification: print the header in `print_process_list`
/// (`lptr/src/commands/process.rs`) before the empty check. The line
/// assertion then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_empty_list_exits_zero() {
    let fixture = Fixture::start(0).await;
    let cat = catalog("en");

    let output = fixture.target_run(&["process", "list"]).await;
    assert_eq!(output.code, 0, "an empty table ends with zero");
    assert_eq!(
        output.stdout_text().trim_end(),
        cat.msg_no_processes(),
        "the message comes from the catalog"
    );
    assert!(output.stderr.is_empty(), "no error line: {}", output.stderr);
}

/// The registry stays on the Target and reaches no wire message.
///
/// The Controller runs one command on the Target. The table of the
/// Target then holds one row, and the table of the Controller holds
/// none. No stream purpose of the wire names a process, and the two
/// read kinds live on the local surface alone.
///
/// Falsification: read the registry of the peer in
/// `handle_process_list` (`lptr-daemon/src/router.rs`), which no local
/// call can do. The empty table of the Controller then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_local_only_no_wire_kind() {
    let fixture = Fixture::start(1).await;
    let cat = catalog("en");

    let running = fixture.start_exec(0, &["--", RUNNING_COMMAND]);
    fixture.wait_entries(1).await;

    let target = fixture.target_run(&["process", "list"]).await;
    assert_eq!(target.code, 0);
    assert_eq!(rows(&target).len(), 1, "the Target holds the entry");

    let controller = fixture.controller_run(0, &["process", "list"]).await;
    assert_eq!(controller.code, 0, "the empty table ends with zero");
    assert_eq!(
        controller.stdout_text().trim_end(),
        cat.msg_no_processes(),
        "the registry of the Target reaches no other Point"
    );

    // The two read kinds stand on the local surface.
    for kind in [lptr_ipc::CMD_PROCESS_LIST, lptr_ipc::CMD_PROCESS_SHOW] {
        assert!(
            lptr_ipc::REQUEST_KINDS.contains(&kind),
            "the local surface must serve {kind}"
        );
    }
    // No stream purpose of the wire names a process.
    for capability in lptr_daemon::Capability::ALL {
        assert!(
            !capability.as_wire().contains("process"),
            "no capability names a process: {}",
            capability.as_wire()
        );
    }
    assert!(
        lptr_daemon::Capability::from_wire(lptr_ipc::CMD_PROCESS_LIST).is_none(),
        "the list kind opens no stream"
    );
    assert!(
        lptr_daemon::Capability::from_wire(lptr_ipc::CMD_PROCESS_STOP).is_none(),
        "the stop kind opens no stream"
    );

    // The case ends its command and waits for the table. No
    // process of this case survives it.
    fixture.end_commands(vec![running]).await;
}

/// The show command prints every field of one process.
///
/// The command runs in a named working directory with a long command
/// text. The output holds the fields of the table, the directory, the
/// process number, and the full text.
///
/// Falsification: drop the `cwd` line from `print_process_show`
/// (`lptr/src/commands/process.rs`). The directory assertion then goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_show_full_fields() {
    let fixture = Fixture::start(1).await;
    let cat = catalog("en");
    let command = long_command();

    let running = fixture.start_exec(0, &["--cwd", "/tmp", "--", &command]);
    fixture.wait_entries(1).await;

    let listed = fixture.target_run(&["process", "list"]).await;
    let id = first_id(&listed);
    let started = rows(&listed)[0][3].clone();

    let output = fixture.target_run(&["process", "show", &id]).await;
    assert_eq!(output.code, 0, "the show must end with zero");
    let text = output.stdout_text();

    let pid = match fixture
        .target
        .daemon()
        .processes()
        .row(&id)
        .expect("the entry must stand")
    {
        lptr_daemon::ProcessRow::Holder(entry) => entry.pid,
    };

    for line in [
        format!("{}:  {}", cat.label_process_id(), id),
        format!("{}:  terminal", cat.get("label-type")),
        format!(
            "{}:  {}",
            cat.label_controller(),
            fixture.controllers[0].short_id()
        ),
        format!("{}:  controller-0", cat.label_name()),
        format!("{}:  {started}", cat.label_started()),
        format!("{}:  running", cat.get("label-state")),
        format!("{}:  {pid}", cat.label_pid()),
        format!("{}:  /tmp", cat.label_directory()),
        format!("{}:  {}", cat.label_command(), visible_field(&command)),
    ] {
        assert!(
            text.contains(&line),
            "the output must hold `{line}`: {text}"
        );
    }
    assert_eq!(
        command.chars().count(),
        300,
        "the command text holds 300 characters"
    );
    assert!(pid > 1, "the process number names a running process");

    // The case ends its command and waits for the table. No
    // process of this case survives it.
    fixture.end_commands(vec![running]).await;
}

/// An identifier that no entry holds gives the not-found error.
///
/// The command prints the catalog line on the error output and ends
/// with the error code. The running entry stays.
///
/// Falsification: answer the first entry of the table in
/// `handle_process_show` (`lptr-daemon/src/router.rs`). The exit code
/// assertion then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_show_unknown_id_exits_one() {
    let fixture = Fixture::start(1).await;
    let cat = catalog("en");

    let running = fixture.start_exec(0, &["--", RUNNING_COMMAND]);
    fixture.wait_entries(1).await;

    let output = fixture.target_run(&["process", "show", "00000000"]).await;
    assert_eq!(output.code, 1, "an unknown identifier ends with one");
    assert!(
        output.stderr.contains(&cat.get("error-process-not-found")),
        "the line comes from the catalog: {}",
        output.stderr
    );
    assert!(
        output.stdout.is_empty(),
        "no field reaches the output: {}",
        output.stdout_text()
    );
    assert_eq!(fixture.entry_count(), 1, "the running entry stays");

    // The case ends its command and waits for the table. No
    // process of this case survives it.
    fixture.end_commands(vec![running]).await;
}

/// The terminal filter keeps the commands of the Target.
///
/// Falsification: answer the empty list for the terminal kind in
/// `handle_process_list` (`lptr-daemon/src/router.rs`). The row count
/// then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_type_terminal_filter() {
    let fixture = Fixture::start(1).await;

    let running = fixture.start_exec(0, &["--", RUNNING_COMMAND]);
    fixture.wait_entries(1).await;

    let output = fixture
        .target_run(&["process", "list", "--type", "terminal"])
        .await;
    assert_eq!(output.code, 0, "the filter ends with zero");
    let table = rows(&output);
    assert_eq!(table.len(), 1, "the terminal filter keeps the command");
    assert_eq!(table[0][1], "terminal", "the row carries the kind");
    assert_eq!(table[0][5], RUNNING_COMMAND, "the row holds the command");

    // The case ends its command and waits for the table. No
    // process of this case survives it.
    fixture.end_commands(vec![running]).await;
}

/// The agent filter gives the empty list and the zero code while no
/// Agent session runs.
///
/// Only an Agent session carries the agent kind, and none runs here. The
/// command of the Controller stays in the table.
///
/// Falsification: drop the kind check at the start of
/// `ProcessRegistry::rows` (`lptr-daemon/src/process/registry.rs`). The
/// empty message then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_type_agent_empty_exit_zero() {
    let fixture = Fixture::start(1).await;
    let cat = catalog("en");

    let running = fixture.start_exec(0, &["--", RUNNING_COMMAND]);
    fixture.wait_entries(1).await;

    let output = fixture
        .target_run(&["process", "list", "--type", "agent"])
        .await;
    assert_eq!(output.code, 0, "the empty list ends with zero");
    assert_eq!(
        output.stdout_text().trim_end(),
        cat.msg_no_processes(),
        "no entry carries the agent kind"
    );
    assert_eq!(
        rows(&fixture.target_run(&["process", "list"]).await).len(),
        1,
        "the command stays in the table"
    );

    // The case ends its command and waits for the table. No
    // process of this case survives it.
    fixture.end_commands(vec![running]).await;
}

/// A kind outside the two is a usage error.
///
/// The command line sends no request at all, so no service takes part.
///
/// Falsification: take the kind as a free text in `ProcessAction::List`
/// (`lptr/src/main.rs`). The exit code then reads one and the case
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn type_unknown_usage_exit_two() {
    let dir = tempfile::TempDir::new().expect("the data directory must exist");
    let output = wait_for_command(
        Fixture::command(dir.path(), "C")
            .args(["process", "list", "--type", "shell"])
            .spawn()
            .expect("the lptr binary must start"),
    )
    .await;

    assert_eq!(output.code, 2, "a wrong value is a usage error");
    assert!(
        output.stderr.contains("shell"),
        "the line names the value: {}",
        output.stderr
    );
    assert!(
        output.stdout.is_empty(),
        "no table reaches the output: {}",
        output.stdout_text()
    );
}

/// Wait for one spawned command and take its output.
async fn wait_for_command(child: std::process::Child) -> Output {
    common::services::wait_for_output(Guard::new(child)).await
}

/// The JSON list holds the stable keys of one entry.
///
/// The command text carries a quote and a line break, and it holds
/// over eighty characters. The JSON form escapes the break and keeps
/// every other byte of the whole text. The kind word and the state
/// word stay English under a Japanese locale.
///
/// Falsification: cut the command text to eighty characters in
/// `process_json` (`lptr/src/commands/process.rs`). The command
/// assertion then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_list_json_shape() {
    let fixture = Fixture::start(1).await;
    let command = quoted_command();

    let running = fixture.start_exec(0, &["--", &command]);
    fixture.wait_entries(1).await;

    let output = fixture
        .target_run_in_locale("ja_JP.UTF-8", &["process", "list", "--json"])
        .await;
    assert_eq!(output.code, 0, "the JSON list ends with zero");
    let text = output.stdout_text();
    assert!(
        text.contains("\\n"),
        "the JSON form escapes the line break: {text}"
    );

    let value: serde_json::Value =
        serde_json::from_str(&text).expect("the output must be one JSON value");
    let entries = value["processes"]
        .as_array()
        .expect("the value holds the process array");
    assert_eq!(entries.len(), 1, "one command gives one entry");
    let entry = &entries[0];
    for key in ENTRY_KEYS {
        assert!(
            entry.get(key).is_some(),
            "the entry must hold {key}: {entry}"
        );
    }
    assert_eq!(entry["kind"], "terminal", "the kind word stays English");
    assert_eq!(entry["state"], "running", "the state word stays English");
    assert!(
        command.chars().count() > 80,
        "the case carries a long command text"
    );
    assert_eq!(
        entry["command"], command,
        "the JSON form carries the whole command text"
    );
    assert_eq!(
        entry["controller_short_id"],
        fixture.controllers[0].short_id().as_str()
    );
    assert_eq!(entry["controller_name"], "controller-0");
    assert!(
        is_point_time(entry["started"].as_str().unwrap_or_default()),
        "the start time carries the time form of the point table: {entry}"
    );
    assert!(
        entry["pid"].as_u64().unwrap_or_default() > 1,
        "the entry names the process number"
    );

    // The case ends its command and waits for the table. No
    // process of this case survives it.
    fixture.end_commands(vec![running]).await;
}

/// The JSON show holds one object with the stable keys.
///
/// The object holds the nine keys of the interface and no other one.
/// The short Device ID of the Controller stands in it. The command
/// key holds the whole text of over eighty characters.
///
/// Falsification: drop the `cwd` key from `process_json`
/// (`lptr/src/commands/process.rs`). The key set assertion then goes
/// RED. A cut of the command text there takes the command assertion.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_show_json_shape() {
    let fixture = Fixture::start(1).await;
    let command = quoted_command();

    let running = fixture.start_exec(0, &["--cwd", "/tmp", "--", &command]);
    fixture.wait_entries(1).await;

    let id = first_id(&fixture.target_run(&["process", "list"]).await);
    let output = fixture
        .target_run_in_locale("ja_JP.UTF-8", &["process", "show", &id, "--json"])
        .await;
    assert_eq!(output.code, 0, "the JSON show ends with zero");

    let entry: serde_json::Value =
        serde_json::from_str(&output.stdout_text()).expect("the output must be one JSON value");
    assert_eq!(entry["id"], id.as_str(), "the object names the entry");
    assert_eq!(entry["kind"], "terminal", "the kind word stays English");
    assert_eq!(entry["state"], "running", "the state word stays English");
    assert_eq!(entry["cwd"], "/tmp", "the object holds the directory");
    assert!(
        command.chars().count() > 80,
        "the case carries a long command text"
    );
    assert_eq!(
        entry["command"], command,
        "the JSON form carries the whole command text"
    );
    assert_eq!(entry["controller_name"], "controller-0");
    assert_eq!(
        entry["controller_short_id"],
        fixture.controllers[0].short_id().as_str(),
        "the object names the Controller that asked"
    );
    assert!(entry["pid"].as_u64().unwrap_or_default() > 1);
    assert!(is_point_time(entry["started"].as_str().unwrap_or_default()));

    // The object holds the keys of the interface and no other one.
    let mut keys: Vec<&str> = entry
        .as_object()
        .expect("the show must answer one object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    let mut sorted = ENTRY_KEYS.to_vec();
    sorted.sort_unstable();
    assert_eq!(keys, sorted, "the object holds the keys of the interface");

    // The case ends its command and waits for the table. No
    // process of this case survives it.
    fixture.end_commands(vec![running]).await;
}

/// The entry stands from before the spawn until the exit status.
///
/// The case polls the table while one command runs for two seconds.
/// The row stands before the command wrote one byte. It stands until
/// the exit, and it leaves inside one second after it.
///
/// Falsification: let `run_feed` of the registry mirror
/// (`lptr-daemon/src/process/mirror.rs`) skip `child_added`. The row
/// then never stands, and the first row assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_entry_present_from_spawn_to_exit() {
    let fixture = Fixture::start(1).await;
    let output_file = tempfile::NamedTempFile::new().expect("the output file must exist");
    let path = output_file.path().to_path_buf();

    let mut child = {
        let mut command = Fixture::command(fixture.controllers[0].dir(), "C");
        command
            .arg("terminal")
            .arg("exec")
            .arg(fixture.target_prefix())
            .arg("--")
            .arg("sleep 2; echo done; exit 0")
            .stdout(std::fs::File::create(&path).expect("the output file must open"));
        Guard::new(command.spawn().expect("the lptr binary must start"))
    };

    let start = Instant::now();
    let mut samples: Vec<(Duration, usize, String, bool)> = Vec::new();
    let mut exit_at: Option<Duration> = None;
    let mut code: Option<i32> = None;
    loop {
        let listed = fixture.target_run(&["process", "list"]).await;
        let table = rows(&listed);
        let state = table.first().map(|row| row[4].clone()).unwrap_or_default();
        let empty_output = std::fs::metadata(&path)
            .map(|data| data.len() == 0)
            .unwrap_or(true);
        samples.push((start.elapsed(), table.len(), state, empty_output));

        if exit_at.is_none()
            && let Some(answer) = child.try_code()
        {
            exit_at = Some(start.elapsed());
            code = Some(answer);
        }
        if let Some(exit) = exit_at
            && start.elapsed() > exit + Duration::from_secs(1)
        {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "the command must end inside the bound"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    assert_eq!(code, Some(0), "the Controller ends with zero");
    let exit_at = exit_at.expect("the command must end");

    // The row stands before the command wrote one byte.
    assert!(
        samples.iter().any(|(_, count, state, empty)| *count == 1
            && *empty
            && (state == "starting" || state == "running")),
        "the entry must stand before the first output byte: {samples:?}"
    );
    // The row stands from the first sample that holds it until the
    // sample that misses it. No sample in between misses it.
    let first_row = samples
        .iter()
        .position(|(_, count, _, _)| *count == 1)
        .expect("one sample must hold the row");
    let gone = samples
        .iter()
        .skip(first_row)
        .position(|(_, count, _, _)| *count == 0)
        .map(|index| index + first_row)
        .expect("one sample must miss the row");
    for (_, count, _, _) in &samples[first_row..gone] {
        assert_eq!(
            *count, 1,
            "the entry stands while the command runs: {samples:?}"
        );
    }
    // The command sleeps for two seconds. The row therefore stands
    // until the exit of that command.
    let gone_at = samples[gone].0;
    assert!(
        gone_at >= Duration::from_millis(1500),
        "the entry stands until the command ends: {samples:?}"
    );
    // The first sample without the row stands at the exit of the
    // command. The Target drops the entry after the Controller can
    // read the end. That sample therefore comes no earlier.
    assert!(
        gone_at + EXIT_MARGIN >= exit_at,
        "the entry leaves no earlier than the exit at {exit_at:?}: {samples:?}"
    );
    // The row leaves inside one second after the exit.
    assert!(
        gone_at <= exit_at + Duration::from_secs(1),
        "the entry must leave inside one second of the exit at {exit_at:?}: {samples:?}"
    );
    assert_eq!(
        std::fs::read_to_string(&path).unwrap_or_default(),
        "done\n",
        "the command wrote its line"
    );
}

/// A command that ended leaves the table.
///
/// Falsification: drop the `mirror_remove` call of the `ChildRemoved`
/// arm of `run_feed` (`lptr-daemon/src/process/mirror.rs`). The row of
/// the ended child then stays, and the wait for an empty table goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_ended_process_leaves_list() {
    let fixture = Fixture::start(1).await;
    let cat = catalog("en");

    let child = fixture.start_exec(0, &["--", "echo hello"]);
    let exec = common::services::wait_for_output(child).await;
    assert_eq!(exec.code, 0, "the command must end with zero");
    assert_eq!(exec.stdout_text(), "hello\n", "the command wrote its line");

    fixture.wait_entries(0).await;
    let output = fixture.target_run(&["process", "list"]).await;
    assert_eq!(output.code, 0, "the empty table ends with zero");
    assert_eq!(
        output.stdout_text().trim_end(),
        cat.msg_no_processes(),
        "the ended command leaves the table"
    );
}

/// The status count follows the rows of the table.
///
/// Falsification: answer zero in `ProcessRegistry::row_count`
/// (`lptr-daemon/src/process/registry.rs`). The status reads that count,
/// and the first count assertion then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_status_count_matches_rows() {
    let fixture = Fixture::start(2).await;
    let cat = catalog("en");

    let first = fixture.start_exec(0, &["--", RUNNING_COMMAND]);
    fixture.wait_entries(1).await;
    let mut second = fixture.start_exec(1, &["--", RUNNING_COMMAND]);
    fixture.wait_entries(2).await;

    let status = fixture.target_run(&["status"]).await;
    assert_eq!(status.code, 0);
    assert!(
        status.stdout_text().contains(&cat.status_processes_line(2)),
        "the status names two processes: {}",
        status.stdout_text()
    );
    assert_eq!(
        status_count(&fixture.target_run(&["status", "--json"]).await),
        2,
        "the JSON status names two processes"
    );
    assert_eq!(
        rows(&fixture.target_run(&["process", "list"]).await).len(),
        2,
        "the table holds two rows"
    );

    second.end();
    fixture.wait_entries(1).await;

    let status = fixture.target_run(&["status"]).await;
    assert!(
        status.stdout_text().contains(&cat.status_processes_line(1)),
        "the status names one process: {}",
        status.stdout_text()
    );
    assert_eq!(
        status_count(&fixture.target_run(&["status", "--json"]).await),
        1,
        "the JSON status names one process"
    );
    assert_eq!(
        rows(&fixture.target_run(&["process", "list"]).await).len(),
        1,
        "the table holds one row"
    );

    // The case ends its command and waits for the table. No
    // process of this case survives it.
    fixture.end_commands(vec![first]).await;
}

/// The process count of one JSON status.
fn status_count(output: &Output) -> u64 {
    let value: serde_json::Value =
        serde_json::from_str(&output.stdout_text()).expect("the status must be one JSON value");
    value["processes"]
        .as_u64()
        .expect("the status holds a count")
}

/// The command column ends at the width of the terminal.
///
/// On a terminal of one hundred columns the column ends with the cut
/// mark, and the row fits the width. A terminal without a size takes
/// the `COLUMNS` variable. On a pipe the full one-line text follows,
/// and the line break of the text is a space.
///
/// Falsification: answer `None` in `output_width`
/// (`lptr/src/commands/process.rs`). The cut mark assertion then goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_command_cut_on_terminal_full_on_pipe() {
    let fixture = Fixture::start(1).await;
    let command = long_command();
    let one_line = command.replace('\n', " ");

    let running = fixture.start_exec(0, &["--", &command]);
    fixture.wait_entries(1).await;

    // A terminal of one hundred columns.
    let lines = run_on_pty(fixture.target.dir(), 100, None, &["process", "list"]);
    assert_eq!(lines.len(), 2, "one header and one row: {lines:?}");
    let row = &lines[1];
    assert!(
        row.ends_with('…'),
        "the column ends with the cut mark: {row}"
    );
    assert!(
        row.chars().count() <= 100,
        "the row fits one hundred columns: {} characters",
        row.chars().count()
    );
    assert!(
        row.contains(&one_line[..20]),
        "the row holds the start of the command: {row}"
    );

    // A terminal without a size takes the variable.
    let narrow = run_on_pty(
        fixture.target.dir(),
        0,
        Some("70"),
        &["process", "list", "--type", "terminal"],
    );
    let narrow_row = &narrow[1];
    assert!(
        narrow_row.ends_with('…'),
        "the narrow column ends with the cut mark: {narrow_row}"
    );
    assert!(
        narrow_row.chars().count() <= 70,
        "the row fits seventy columns: {} characters",
        narrow_row.chars().count()
    );
    assert!(
        narrow_row.chars().count() < row.chars().count(),
        "a narrow terminal cuts more"
    );

    // The five columns before the command need 65 characters. A
    // terminal of sixty columns leaves no room for the command, so the
    // row ends at the state.
    let tight = run_on_pty(fixture.target.dir(), 0, Some("60"), &["process", "list"]);
    let tight_row = &tight[1];
    assert!(
        tight_row.ends_with("running"),
        "a row without room holds no command text: {tight_row}"
    );
    // One column is room for the cut mark alone. The mark says
    // nothing about the command, so the row ends at the state too.
    let one_column = run_on_pty(fixture.target.dir(), 0, Some("66"), &["process", "list"]);
    assert_eq!(
        one_column[1], *tight_row,
        "a row with one column holds no command text: {}",
        one_column[1]
    );
    assert!(
        tight_row.chars().count() < narrow_row.chars().count(),
        "a tighter terminal cuts more"
    );

    // A pipe carries the full text on one line.
    let piped = fixture.target_run(&["process", "list"]).await;
    let table = rows(&piped);
    assert_eq!(table.len(), 1, "one command gives one row");
    assert_eq!(
        table[0][5], one_line,
        "the pipe carries the full text on one line"
    );
    assert!(
        !table[0][5].contains('…'),
        "the pipe cuts nothing: {}",
        table[0][5]
    );
    assert_eq!(piped.lines().len(), 2, "the row is one line");

    // The case ends its command and waits for the table. No
    // process of this case survives it.
    fixture.end_commands(vec![running]).await;
}

/// A wide table fits the width of the terminal.
///
/// The catalog and the command text of this case are Chinese. Each
/// character of both takes two columns of the terminal. Every line
/// fits the width, and the cut of the command keeps whole characters.
///
/// Falsification: count the characters in `width_of`
/// (`lptr/src/commands/process.rs`). The row is then wider than the
/// terminal and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_wide_command_fits_the_terminal() {
    let fixture = Fixture::start(1).await;
    let chinese = catalog("zh-Hans");
    let command = wide_command();

    let running = fixture.start_exec(0, &["--", &command]);
    fixture.wait_entries(1).await;

    let lines = run_on_pty_in_locale(
        fixture.target.dir(),
        "zh_CN.UTF-8",
        0,
        Some("70"),
        &["process", "list"],
    );
    assert_eq!(lines.len(), 2, "one header and one row: {lines:?}");
    for line in &lines {
        assert!(
            display_width(line) <= 70,
            "the line fits seventy columns: {line} ({} columns)",
            display_width(line)
        );
    }
    assert!(
        lines[0].contains(&chinese.header_command())
            && lines[1].contains(&chinese.process_state_word("running")),
        "the table carries the words of the Chinese catalog: {lines:?}"
    );

    // A wider terminal cuts inside the Chinese part of the command.
    let wider = run_on_pty_in_locale(
        fixture.target.dir(),
        "zh_CN.UTF-8",
        0,
        Some("80"),
        &["process", "list"],
    );
    assert!(
        display_width(&wider[1]) <= 80,
        "the row fits eighty columns: {}",
        wider[1]
    );
    let cell = wider[1]
        .rsplit("  ")
        .next()
        .expect("the row holds a command cell");
    assert!(
        cell.ends_with('…'),
        "the command column ends with the cut mark: {cell}"
    );
    let kept = cell.trim_end_matches('…');
    assert!(
        command.starts_with(kept),
        "the cut keeps the first characters of the command: {kept}"
    );
    assert!(
        kept.chars().filter(|c| !c.is_ascii()).count() >= 2,
        "the cut runs inside the Chinese part: {kept}"
    );

    // The case ends its command and waits for the table. No
    // process of this case survives it.
    fixture.end_commands(vec![running]).await;
}

/// No character of a command drives the terminal of the owner.
///
/// The Controller chooses the command text. This text carries an
/// escape sequence of a terminal, a tab, and a bell. It also carries
/// a character of the second control block. A line break and a
/// right-to-left override end it. The row of the table and the field
/// of the show hold the visible form of each one. The JSON form
/// carries the exact text.
///
/// Falsification: pass `process.command` to the row in
/// `process_table` (`lptr/src/commands/process.rs`). The assertion on
/// the escape character then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_control_text_never_reaches_the_terminal() {
    let fixture = Fixture::start(1).await;
    let cat = catalog("en");
    let command = control_command();

    let running = fixture.start_exec(0, &["--", &command]);
    fixture.wait_entries(1).await;

    // The table on a terminal holds the visible form of the command.
    let lines = run_on_pty(fixture.target.dir(), 200, None, &["process", "list"]);
    assert_eq!(lines.len(), 2, "one header and one row: {lines:?}");
    let row = &lines[1];
    assert!(
        row.ends_with(VISIBLE_ROW_COMMAND),
        "the row holds the visible command: {row}"
    );
    for character in CONTROL_CHARACTERS {
        assert!(
            !row.contains(character),
            "no {character:?} reaches the terminal: {row}"
        );
    }

    // The show holds the visible form with the escape of the break.
    let id = first_id(&fixture.target_run(&["process", "list"]).await);
    let shown = fixture.target_run(&["process", "show", &id]).await;
    assert_eq!(shown.code, 0, "the show must end with zero");
    let text = shown.stdout_text();
    assert!(
        text.contains(&format!("{}:  {VISIBLE_SHOW_COMMAND}", cat.label_command())),
        "the field holds the visible command: {text}"
    );
    for character in CONTROL_CHARACTERS {
        assert!(
            !text.contains(character),
            "no {character:?} reaches the terminal: {text}"
        );
    }
    assert_eq!(
        text.lines().count(),
        9,
        "the break of the command starts no line: {text}"
    );

    // The JSON form carries the text as the Controller wrote it.
    let json = fixture
        .target_run(&["process", "show", &id, "--json"])
        .await;
    let entry: serde_json::Value =
        serde_json::from_str(&json.stdout_text()).expect("the output must be one JSON value");
    assert_eq!(
        entry["command"], command,
        "the JSON form carries the exact text"
    );

    // The case ends its command and waits for the table. No
    // process of this case survives it.
    fixture.end_commands(vec![running]).await;
}

/// The name and the directory never drive the terminal of the owner.
///
/// The record of the Controller carries an escape sequence of a
/// terminal. It carries a tab and a character that reorders the line
/// too. The working directory of the command carries such characters
/// as well. The show holds the visible form of both fields. The JSON
/// forms hold the exact text of each one.
///
/// The link flow refuses such a name today. The case writes the
/// record itself, the way an older release could leave one.
///
/// Falsification: print `process.cwd` in `print_process_show`
/// (`lptr/src/commands/process.rs`). The directory assertion then goes
/// RED. Print `process.controller_name` there, and the name assertion
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_unsafe_name_and_directory_never_reach_the_terminal() {
    let fixture = Fixture::start(1).await;
    let cat = catalog("en");
    let home = tempfile::TempDir::new().expect("the directory must exist");
    let work = home.path().join(UNSAFE_DIR_NAME);
    std::fs::create_dir(&work).expect("the working directory must exist");
    let work_text = work.to_string_lossy().into_owned();
    let visible_work = format!("{}/{VISIBLE_DIR_NAME}", home.path().to_string_lossy());

    fixture
        .target
        .seed_record(&fixture.controllers[0], true, false, UNSAFE_CONTROLLER_NAME);

    let running = fixture.start_exec(0, &["--cwd", &work_text, "--", RUNNING_COMMAND]);
    fixture.wait_entries(1).await;

    // The show holds the visible form of the name and of the
    // directory.
    let id = first_id(&fixture.target_run(&["process", "list"]).await);
    let shown = fixture.target_run(&["process", "show", &id]).await;
    assert_eq!(shown.code, 0, "the show must end with zero");
    let text = shown.stdout_text();
    assert!(
        text.contains(&format!("{}:  {VISIBLE_CONTROLLER_NAME}", cat.label_name())),
        "the name line holds the visible name: {text}"
    );
    assert!(
        text.contains(&format!("{}:  {visible_work}", cat.label_directory())),
        "the directory line holds the visible directory: {text}"
    );
    for character in UNSAFE_FIELD_CHARACTERS {
        assert!(
            !text.contains(character),
            "no {character:?} reaches the terminal: {text}"
        );
    }
    assert_eq!(
        text.lines().count(),
        9,
        "every field of the show keeps one line: {text}"
    );

    // The table on a terminal carries no character of the two fields.
    let lines = run_on_pty(fixture.target.dir(), 200, None, &["process", "list"]);
    assert_eq!(lines.len(), 2, "one header and one row: {lines:?}");
    for character in UNSAFE_FIELD_CHARACTERS {
        assert!(
            !lines[1].contains(character),
            "no {character:?} reaches the row: {}",
            lines[1]
        );
    }

    // The JSON forms carry the text of the two fields as it stands.
    let shown_json = fixture
        .target_run(&["process", "show", &id, "--json"])
        .await;
    let entry: serde_json::Value =
        serde_json::from_str(&shown_json.stdout_text()).expect("the output must be one JSON value");
    assert_eq!(
        entry["controller_name"], UNSAFE_CONTROLLER_NAME,
        "the JSON form carries the exact name"
    );
    assert_eq!(
        entry["cwd"], work_text,
        "the JSON form carries the exact directory"
    );

    let list_json = fixture.target_run(&["process", "list", "--json"]).await;
    let table: serde_json::Value =
        serde_json::from_str(&list_json.stdout_text()).expect("the output must be one JSON value");
    assert_eq!(
        table["processes"][0]["controller_name"], UNSAFE_CONTROLLER_NAME,
        "the list in JSON carries the exact name"
    );
    assert_eq!(
        table["processes"][0]["cwd"], work_text,
        "the list in JSON carries the exact directory"
    );

    // The case ends its command and waits for the table. No
    // process of this case survives it.
    fixture.end_commands(vec![running]).await;
}

/// Every line of the group comes from the catalog.
///
/// The case runs the list, the show, and the error under a Japanese
/// locale. Each line is the text of the Japanese catalog, and the
/// command text of the process stays unchanged.
///
/// Falsification: print the English word of the state in
/// `print_process_list` (`lptr/src/commands/process.rs`). The state
/// assertion then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_localized_lines() {
    let fixture = Fixture::start(1).await;
    let japanese = catalog("ja");

    let running = fixture.start_exec(0, &["--", RUNNING_COMMAND]);
    fixture.wait_entries(1).await;

    let listed = fixture
        .target_run_in_locale("ja_JP.UTF-8", &["process", "list"])
        .await;
    assert_eq!(listed.code, 0);
    let header = listed.lines()[0].clone();
    for word in [
        japanese.header_id(),
        japanese.get("header-type"),
        japanese.header_controller(),
        japanese.header_started(),
        japanese.get("header-state"),
        japanese.header_command(),
    ] {
        assert!(
            header.contains(&word),
            "the header must hold {word}: {header}"
        );
    }
    let table = rows(&listed);
    assert_eq!(
        table[0][4],
        japanese.process_state_word("running"),
        "the state word comes from the Japanese catalog"
    );
    assert_eq!(
        table[0][1],
        japanese.process_kind_word("terminal"),
        "the kind word comes from the Japanese catalog"
    );
    assert_eq!(
        table[0][5], RUNNING_COMMAND,
        "the command text never changes with the locale"
    );

    let id = table[0][0].clone();
    let shown = fixture
        .target_run_in_locale("ja_JP.UTF-8", &["process", "show", &id])
        .await;
    assert_eq!(shown.code, 0);
    for label in [
        japanese.label_process_id(),
        japanese.label_controller(),
        japanese.label_started(),
        japanese.label_pid(),
        japanese.label_directory(),
        japanese.label_command(),
    ] {
        assert!(
            shown.stdout_text().contains(&format!("{label}:  ")),
            "the show must hold the label {label}: {}",
            shown.stdout_text()
        );
    }
    assert!(
        shown.stdout_text().contains(RUNNING_COMMAND),
        "the command text never changes with the locale: {}",
        shown.stdout_text()
    );

    let missing = fixture
        .target_run_in_locale("ja_JP.UTF-8", &["process", "show", "00000000"])
        .await;
    assert_eq!(missing.code, 1);
    assert!(
        missing
            .stderr
            .contains(&japanese.get("error-process-not-found")),
        "the error line comes from the Japanese catalog: {}",
        missing.stderr
    );

    // The empty table of the Target carries the Japanese message.
    let empty = fixture
        .target_run_in_locale("ja_JP.UTF-8", &["process", "list", "--type", "agent"])
        .await;
    assert_eq!(
        empty.stdout_text().trim_end(),
        japanese.msg_no_processes(),
        "the empty message comes from the Japanese catalog"
    );

    // Every catalog of the sixteen locales holds the new keys.
    let locales = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("locales");
    let mut counted = 0;
    for folder in std::fs::read_dir(&locales).expect("the locale folder must read") {
        let path = folder
            .expect("the locale entry must read")
            .path()
            .join("lptr.ftl");
        let content = std::fs::read_to_string(&path).expect("the catalog must read");
        let keys = lptr::i18n::catalog_keys(&content);
        for key in PROCESS_KEYS {
            assert!(
                keys.contains(*key),
                "{} must hold the key {key}",
                path.display()
            );
        }
        counted += 1;
    }
    assert_eq!(counted, 16, "the command line holds sixteen catalogs");

    // The case ends its command and waits for the table. No
    // process of this case survives it.
    fixture.end_commands(vec![running]).await;
}

/// The keys of one entry of the JSON form.
///
/// The interface of the command holds these nine keys. No other key
/// stands in an entry.
const ENTRY_KEYS: &[&str] = &[
    "id",
    "kind",
    "controller_short_id",
    "controller_name",
    "started",
    "state",
    "command",
    "cwd",
    "pid",
];

/// The catalog keys of the process group.
///
/// Every catalog of the sixteen locales holds each one of them. The
/// word of the type column and the word of the state column come from
/// the network table. They stand outside this list.
const PROCESS_KEYS: &[&str] = &[
    "header-id",
    "header-controller",
    "header-started",
    "header-command",
    "msg-no-processes",
    "error-process-not-found",
    "state-starting",
    "state-running",
    "state-ending",
    "kind-terminal",
    "kind-agent",
    "label-process-id",
    "label-controller",
    "label-started",
    "label-command",
    "label-directory",
    "label-pid",
];

// ---------------------------------------------------------------------------
// Command texts
// ---------------------------------------------------------------------------

/// A command text of 300 characters with one line break.
///
/// The command runs for ten minutes. The rest of each line is a
/// comment of the shell, so the text is long and the process lives.
fn long_command() -> String {
    let head = format!("{RUNNING_COMMAND} # ");
    let tail = "\n# ";
    let padding = 300 - head.chars().count() - tail.chars().count();
    format!(
        "{head}{}{tail}{}",
        "a".repeat(padding / 2),
        "b".repeat(padding - padding / 2)
    )
}

/// A command text with a quote and a line break in one word.
///
/// The text holds over eighty characters. A JSON form that cuts the
/// command therefore shows in a case.
fn quoted_command() -> String {
    format!(
        "{RUNNING_COMMAND} # say \"hi\"\n# second line {}",
        "c".repeat(80)
    )
}

/// The visible form of one command text in a field of the show.
///
/// The field holds one line. A line break of the text therefore
/// stands as its escape.
fn visible_field(command: &str) -> String {
    command.replace('\n', "\\n")
}

/// A command text with a long comment in Chinese.
///
/// Each character of the comment takes two columns of a terminal.
fn wide_command() -> String {
    format!("{RUNNING_COMMAND} # 睡眠六百秒的中文注释很长很长")
}

/// The width of one line in terminal columns.
fn display_width(line: &str) -> usize {
    unicode_width::UnicodeWidthStr::width(line)
}

/// A command text with the characters that a terminal runs.
///
/// Each one stands in a comment of the shell, so the command itself
/// runs. The line break starts a second comment line.
fn control_command() -> String {
    format!("{RUNNING_COMMAND} # \u{1b}[31m\tbell\u{7}\u{9b}m\u{202e}txt\n# tail")
}

/// The characters of the control command that no terminal must run.
const CONTROL_CHARACTERS: [char; 5] = ['\u{1b}', '\t', '\u{7}', '\u{9b}', '\u{202e}'];

/// The visible form of the control command in one row.
///
/// The row holds one line, so the break of the text is one space.
const VISIBLE_ROW_COMMAND: &str = "sleep 600 # \\x1b[31m\\tbell\\x07\\u{9b}m\\u{202e}txt # tail";

/// The visible form of the control command in one field.
const VISIBLE_SHOW_COMMAND: &str = "sleep 600 # \\x1b[31m\\tbell\\x07\\u{9b}m\\u{202e}txt\\n# tail";

/// The name of the working directory that one case creates.
///
/// The name carries the escape character of a terminal. It also
/// carries a character that reorders the rest of the line.
const UNSAFE_DIR_NAME: &str = "work\u{1b}[31m\u{202e}dir";

/// The visible form of that directory name.
const VISIBLE_DIR_NAME: &str = "work\\x1b[31m\\u{202e}dir";

/// The display name of the Controller record of one case.
const UNSAFE_CONTROLLER_NAME: &str = "desk\u{1b}[31m\tA\u{202e}B";

/// The visible form of that display name.
const VISIBLE_CONTROLLER_NAME: &str = "desk\\x1b[31m\\tA\\u{202e}B";

/// The characters of the unsafe name and the unsafe directory.
const UNSAFE_FIELD_CHARACTERS: [char; 3] = ['\u{1b}', '\t', '\u{202e}'];

/// The rows of the Agent sessions carry the agent kind.
///
/// One Agent session of the Codex fixture runs on the Target, beside one
/// terminal session. `process list --type agent` shows one row of the
/// kind `agent`. The row holds the command text of the fixture, the
/// session directory, and the PID of the fixture. `--type terminal` shows the
/// terminal session alone. The table without a kind holds both.
/// `process show` of the row names the agent kind.
///
/// Falsification: let `session_entry` of `process/mirror.rs` give every
/// summary the kind `terminal`. The agent filter then lists no row, and
/// the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_sessions_list_with_the_agent_kind() {
    use common::fake_agent::{AgentBench, FakeType, Hup};
    let bench = AgentBench::start().await;
    let prefix = bench.prefix();
    let shell = bench
        .on_controller(&["terminal", "new", &prefix, "-d", "--name", "t1"])
        .await;
    assert_eq!(shell.code, 0, "{}", shell.stderr);
    let script = bench.add("codex-work", FakeType::Codex, Hup::Default).await;
    let work = bench.folder("work");
    bench.new_detached("codex-work", "a1", &work).await;
    assert!(
        bench
            .fakes
            .wait_ready("codex-work", 1, Duration::from_secs(20))
    );
    let json = |output: &Output| -> Vec<serde_json::Value> {
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
        value["processes"].as_array().cloned().unwrap_or_default()
    };
    let agents = json(
        &bench
            .on_target(&["process", "list", "--type", "agent", "--json"])
            .await,
    );
    assert_eq!(agents.len(), 1, "{agents:?}");
    let row = &agents[0];
    assert_eq!(row["kind"], "agent");
    assert_eq!(
        row["command"],
        format!(
            "{} --disable daemon_auto_start --profile work",
            script.display()
        )
    );
    assert_eq!(row["cwd"], work.display().to_string());
    assert_eq!(
        row["pid"].as_i64(),
        bench.fakes.pid("codex-work").map(i64::from)
    );
    let terminals = json(
        &bench
            .on_target(&["process", "list", "--type", "terminal", "--json"])
            .await,
    );
    assert_eq!(terminals.len(), 1, "{terminals:?}");
    assert_eq!(terminals[0]["kind"], "terminal");
    let all = json(&bench.on_target(&["process", "list", "--json"]).await);
    assert_eq!(all.len(), 2);
    let shown = bench
        .on_target(&["process", "show", row["id"].as_str().unwrap_or("")])
        .await;
    assert_eq!(shown.code, 0, "{}", shown.stderr);
    assert!(
        shown
            .stdout_text()
            .lines()
            .any(|line| line.starts_with("Type:") && line.contains("agent")),
        "{}",
        shown.stdout_text()
    );
}
