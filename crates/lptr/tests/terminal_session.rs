//! Command-line tests of `lptr terminal new` and `lptr terminal list`.
//!
//! One Controller and one Target run inside the test process. The Target
//! starts its session holder from the `lptr` binary of this build. A guard
//! ends that holder at the end of each case.

mod common;

use std::os::unix::fs::PermissionsExt;

use std::time::{Duration, Instant};

use common::holders::{HolderGuard, children_of, holder_pids, send_signal};
use common::pty::{PTY_BOUND, PtyClient};
use common::services::{Fixture, Guard, Output, wait_for_output};
use lptr::client::{open_connection, read_server_msg, send_request};
use lptr::i18n::Catalog;
use lptr_cap_terminal::session_msg::MAX_NAME_CHARS;
use lptr_cap_terminal::session_msg::{SessionMsg, decode};
use lptr_ipc::{CMD_TERMINAL_ATTACH, ServerMsg, TerminalAttachParams, encode_body};

/// Read the English catalog.
fn english() -> Catalog {
    Catalog::load(&["en".parse().expect("a valid language tag")])
}

/// Read the list of the Target as JSON.
async fn list_json(fixture: &Fixture) -> serde_json::Value {
    let prefix = fixture.target_prefix();
    let output = fixture
        .controller_run(0, &["terminal", "list", &prefix, "--json"])
        .await;
    assert_eq!(output.code, 0, "the list must pass: {}", output.stderr);
    serde_json::from_slice(&output.stdout).expect("the list must be JSON")
}

/// Run `terminal new -d` with more arguments against the Target.
async fn new_detached(fixture: &Fixture, arguments: &[&str]) -> Output {
    let prefix = fixture.target_prefix();
    let mut all = vec!["terminal", "new", prefix.as_str(), "-d"];
    all.extend_from_slice(arguments);
    fixture.controller_run(0, &all).await
}

/// The name, directory, and shell options, and every refusal of them.
///
/// The first start gives a session `build` in `/tmp` with `/bin/sh`. A
/// second start with the same name gives `name_in_use`, exit code 1, and
/// the list keeps one session. The names `a:b`, `a.b`, `-x`, `$x`, and one
/// of 65 characters are usage errors, exit code 2. A missing directory, an
/// unreadable directory, and a missing shell give `cwd_missing`,
/// `cwd_unreadable`, and `shell_invalid`, exit code 1. No refusal leaves
/// a session, a registry entry, or a process. The only child of the
/// holder stays the shell of `build`. The process list of the Target
/// holds the entry of `build` alone.
///
/// Falsification: let `SessionTable::pick_name` accept a name in use. The
/// second start then passes, and its exit code assertion goes RED. Let
/// `ProcessRegistry::rows` leave the mirror of the holder out. The process
/// list then misses `build`, and the registry assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_options() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let cat = english();

    let first = new_detached(
        &fixture,
        &["--name", "build", "--cwd", "/tmp", "--shell", "/bin/sh"],
    )
    .await;
    assert_eq!(first.code, 0, "the first start must pass: {}", first.stderr);
    assert_eq!(first.stdout_text(), "build\n", "the start prints the name");
    let list = list_json(&fixture).await;
    assert_eq!(list["holder"], "running");
    let sessions = list["sessions"]
        .as_array()
        .expect("the list holds sessions");
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["name"], "build");
    assert_eq!(sessions[0]["directory"], "/tmp");
    assert_eq!(sessions[0]["shell"], "/bin/sh");
    assert_eq!(
        sessions[0]["creator"]["short_id"],
        fixture.controllers[0].short_id(),
        "the Target names the real Controller"
    );
    let build_shell = sessions[0]["shell_pid"]
        .as_i64()
        .and_then(|pid| i32::try_from(pid).ok())
        .unwrap_or(0);
    assert!(build_shell > 0);
    let holder = holder_pids(fixture.target.dir());
    assert_eq!(holder.len(), 1, "one holder runs");
    assert_eq!(
        children_of(holder[0]),
        vec![build_shell],
        "the holder has one child: the shell of the session"
    );

    let again = new_detached(&fixture, &["--name", "build"]).await;
    assert_eq!(again.code, 1, "a name in use fails: {}", again.stderr);
    assert!(
        again.stderr.contains(&cat.get("error-name-in-use")),
        "the refusal names the cause: {}",
        again.stderr
    );

    let long = "n".repeat(MAX_NAME_CHARS + 1);
    for name in ["a:b", "a.b", "-x", "$x", long.as_str()] {
        let argument = format!("--name={name}");
        let output = new_detached(&fixture, &[&argument]).await;
        assert_eq!(output.code, 2, "the name {name:?} is a usage error");
    }

    let blocked = tempfile::TempDir::new().expect("the directory must exist");
    let locked = blocked.path().join("locked");
    std::fs::create_dir(&locked).expect("the locked directory must exist");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))
        .expect("the mode must change");
    let locked_path = locked.display().to_string();
    let refusals = [
        (vec!["--cwd", "/no/such/directory"], "error-cwd-missing"),
        (vec!["--cwd", locked_path.as_str()], "error-cwd-unreadable"),
        (vec!["--shell", "/no/such/shell"], "error-shell-invalid"),
    ];
    for (arguments, key) in refusals {
        let output = new_detached(&fixture, &arguments).await;
        assert_eq!(output.code, 1, "{arguments:?} fails with code 1");
        assert!(
            output.stderr.contains(&cat.get(key)),
            "{arguments:?} names {key}: {}",
            output.stderr
        );
    }
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700))
        .expect("the mode must change back");

    let list = list_json(&fixture).await;
    let names: Vec<&str> = list["sessions"]
        .as_array()
        .expect("the list holds sessions")
        .iter()
        .filter_map(|session| session["name"].as_str())
        .collect();
    assert_eq!(names, vec!["build"], "no refusal leaves a session");
    let build_id = list["sessions"][0]["id"].clone();
    let processes = fixture.target_run(&["process", "list", "--json"]).await;
    assert_eq!(
        processes.code, 0,
        "the list must pass: {}",
        processes.stderr
    );
    let processes: serde_json::Value =
        serde_json::from_slice(&processes.stdout).expect("the list must be JSON");
    let ids: Vec<&serde_json::Value> = processes["processes"]
        .as_array()
        .expect("the list holds processes")
        .iter()
        .map(|row| &row["id"])
        .collect();
    assert_eq!(ids, vec![&build_id], "no refusal leaves a registry entry");
    assert_eq!(
        children_of(holder[0]),
        vec![build_shell],
        "no refusal leaves a process"
    );
}

/// A Point without a terminal session prints the catalog line.
///
/// No holder runs, so the list starts none. The command exits with
/// code 0. The JSON form names the absent holder and an empty list.
///
/// Falsification: let the relay start a holder for a list. The holder
/// then answers `running`, and the JSON assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_list_prints_the_catalog_line() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let prefix = fixture.target_prefix();
    let output = fixture
        .controller_run(0, &["terminal", "list", &prefix])
        .await;
    assert_eq!(output.code, 0, "the list must pass: {}", output.stderr);
    assert_eq!(
        output.stdout_text().trim(),
        english().get("msg-terminal-list-empty")
    );
    let list = list_json(&fixture).await;
    assert_eq!(list["holder"], "absent");
    assert_eq!(list["sessions"], serde_json::json!([]));
    assert!(
        common::holders::holder_pids(fixture.target.dir()).is_empty(),
        "a list starts no holder"
    );
}

/// The detach key of the default sequence: `ctrl-\` then `d`.
const DETACH: &[u8] = b"\x1cd";

/// Start an attach client on a pty against the Controller of a fixture.
fn client(fixture: &Fixture, args: &[&str], env: &[(&str, &str)]) -> PtyClient {
    PtyClient::spawn(fixture.controllers[0].dir(), args, env, 80, 24)
}

/// Type a line that prints a marker, and wait until the screen shows it.
///
/// The marker comes from the arithmetic of the shell, so the echo of the
/// typed line never holds it.
fn wait_ready(client: &mut PtyClient, tag: &str) {
    client.type_bytes(format!("echo {tag}-$((6*7))\r").as_bytes());
    assert!(
        client.wait_text(&format!("{tag}-42"), PTY_BOUND),
        "the shell must answer: {}",
        client.screen_text()
    );
}

/// `terminal new` enters a login shell over Local.
///
/// The shell sees `TERM=xterm-256color` and `COLORTERM=truecolor`. One
/// holder runs, in a session of its own, not in the session of the
/// Service. A second client on the stream reads session events only.
/// Each body decodes as a message of the session protocol. The typed text
/// comes back inside `output` events alone.
///
/// Falsification: set `PANE_TERM` to `vt100` (`holder/pty.rs`). The shell
/// then prints that type, and the screen assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_enters_the_shell() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let prefix = fixture.target_prefix();
    let mut shell = client(
        &fixture,
        &["terminal", "new", &prefix, "--name", "main"],
        &[],
    );
    shell.type_bytes(b"echo $TERM $COLORTERM\r");
    assert!(
        shell.wait_text("xterm-256color truecolor", PTY_BOUND),
        "the shell must see the terminal type: {}",
        shell.screen_text()
    );

    let holders = holder_pids(fixture.target.dir());
    assert_eq!(holders.len(), 1, "one holder runs");
    // SAFETY: `getsid` takes one number and touches no memory.
    let holder_session = unsafe { libc::getsid(holders[0]) };
    // SAFETY: as above; zero names this process, which runs the Service.
    let service_session = unsafe { libc::getsid(0) };
    assert_eq!(
        holder_session, holders[0],
        "the holder leads its own session"
    );
    assert_ne!(
        holder_session, service_session,
        "not the session of the Service"
    );

    // A second client reads the stream of the same session.
    let (mut reader, mut writer) = open_connection(fixture.controllers[0].dir())
        .await
        .expect("the Controller must answer");
    let params = encode_body(&TerminalAttachParams {
        point: prefix.clone(),
        session: "main".to_string(),
        cols: None,
        rows: None,
        control: true,
        network: None,
    })
    .expect("the params must encode");
    send_request(&mut writer, CMD_TERMINAL_ATTACH, &params)
        .await
        .expect("the request must go out");
    let mut kinds = Vec::new();
    let mut in_output = false;
    let mut typed = false;
    let deadline = Instant::now() + PTY_BOUND;
    while !in_output {
        assert!(Instant::now() < deadline, "the marker must come back");
        let message = tokio::time::timeout(Duration::from_secs(5), read_server_msg(&mut reader))
            .await
            .expect("an event must come")
            .expect("the stream must stay open");
        let ServerMsg::Update { body } = message else {
            panic!("the stream must carry updates: {message:?}");
        };
        let event = decode(&body).expect("every body is a session message");
        kinds.push(event.kind());
        let holds_marker = String::from_utf8_lossy(&body).contains("capture-42");
        match &event {
            SessionMsg::Snapshot { .. } if !typed => {
                typed = true;
                shell.type_bytes(b"echo capture-$((6*7))\r");
            }
            SessionMsg::Output { data, .. } => {
                in_output = String::from_utf8_lossy(data).contains("capture-42");
            }
            _ => assert!(
                !holds_marker,
                "only output carries the text: {}",
                event.kind()
            ),
        }
    }
    assert_eq!(kinds.first(), Some(&"attached"));
    assert_eq!(kinds.get(1), Some(&"snapshot"));
    drop(writer);

    shell.type_bytes(DETACH);
    let status = shell.wait_exit(PTY_BOUND).expect("the client must end");
    assert_eq!(status.code(), Some(0));
}

/// The variable that turns [`curses_program`] into the test program.
const CURSES_LOG: &str = "LPTR_TEST_CURSES_LOG";

/// Read one answer of the terminal, up to its last byte.
fn read_answer(last: u8) -> Vec<u8> {
    let mut answer = Vec::new();
    let mut byte = [0u8; 1];
    while std::io::Read::read(&mut std::io::stdin(), &mut byte).unwrap_or(0) == 1 {
        answer.push(byte[0]);
        if byte[0] == last {
            break;
        }
    }
    answer
}

/// Draw one frame of the test program.
fn draw_frame(frame: usize, keys: &str) {
    let text = format!(
        "\x1b[H\x1b[2J\x1b[1;31mframe {frame}\x1b[0m\x1b[5;10H\x1b[42;30mbox\x1b[0m\x1b[10;1Hkeys: {keys}"
    );
    let mut out = std::io::stdout();
    let _ = std::io::Write::write_all(&mut out, text.as_bytes());
    let _ = std::io::Write::flush(&mut out);
}

/// A full-screen test program in the style of a curses program.
///
/// Without [`CURSES_LOG`] the test does nothing. With it, the process
/// runs in a pane. It enters the alternate screen, asks for DA1 and CPR,
/// and logs every answer that comes, also late ones. It then draws one
/// frame per key: a colored title, a colored box, and the keys so far.
/// The key `q` ends it.
#[test]
fn curses_program() {
    let Some(log) = std::env::var_os(CURSES_LOG) else {
        return;
    };
    // SAFETY: `termios` holds plain numbers and arrays. A zeroed value of
    // that shape is valid, and `tcgetattr` writes every field.
    let mut saved: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `saved` is a live local of the shape that `tcgetattr` writes.
    assert_eq!(unsafe { libc::tcgetattr(0, &mut saved) }, 0);
    let mut raw = saved;
    // SAFETY: `raw` is a live local of the shape that `cfmakeraw` changes.
    unsafe { libc::cfmakeraw(&mut raw) };
    // SAFETY: `raw` is a live local of the shape that `tcsetattr` reads.
    assert_eq!(unsafe { libc::tcsetattr(0, libc::TCSANOW, &raw) }, 0);
    let mut out = std::io::stdout();
    let _ = std::io::Write::write_all(&mut out, b"\x1b[?1049h\x1b[H\x1b[2J\x1b[c");
    let _ = std::io::Write::flush(&mut out);
    let primary = read_answer(b'c');
    let _ = std::io::Write::write_all(&mut out, b"\x1b[6n");
    let _ = std::io::Write::flush(&mut out);
    let position = read_answer(b'R');
    let _ = std::io::Write::write_all(&mut out, b"\x1b[>c");
    let _ = std::io::Write::flush(&mut out);
    let secondary = read_answer(b'c');
    // Every later answer arrives within half a second.
    let mut late = raw;
    late.c_cc[libc::VMIN] = 0;
    late.c_cc[libc::VTIME] = 5;
    // SAFETY: `late` is a live local of the shape that `tcsetattr` reads.
    unsafe { libc::tcsetattr(0, libc::TCSANOW, &late) };
    let mut extra = vec![0u8; 256];
    let got = std::io::Read::read(&mut std::io::stdin(), &mut extra).unwrap_or(0);
    extra.truncate(got);
    // SAFETY: as above.
    unsafe { libc::tcsetattr(0, libc::TCSANOW, &raw) };
    std::fs::write(
        &log,
        format!("DA1 {primary:?}\nCPR {position:?}\nDA2 {secondary:?}\nLATE {extra:?}\n"),
    )
    .expect("the log must be written");
    let mut keys = String::new();
    draw_frame(0, &keys);
    let mut byte = [0u8; 1];
    while std::io::Read::read(&mut std::io::stdin(), &mut byte).unwrap_or(0) == 1 && byte[0] != b'q'
    {
        keys.push(char::from(byte[0]));
        draw_frame(keys.len(), &keys);
    }
    let _ = std::io::Write::write_all(&mut out, b"\x1b[?1049l");
    let _ = std::io::Write::flush(&mut out);
    // SAFETY: `saved` holds the settings of the start.
    unsafe { libc::tcsetattr(0, libc::TCSANOW, &saved) };
}

/// Wait until the screen shows one frame of the test program.
fn wait_frame(client: &mut PtyClient, frame: usize, keys: &str) -> bool {
    let title = format!("frame {frame}");
    let keys_row = format!("keys: {keys}");
    client.wait_screen(PTY_BOUND, |state| {
        state.text(0) == title
            && state.text(4) == "         box"
            && state.text(9) == keys_row.trim_end()
            && (1..state.rows)
                .filter(|row| *row != 4 && *row != 9)
                .all(|row| state.text(row).is_empty())
    })
}

/// A full-screen program draws, answers keys, and comes back whole.
///
/// The test program runs in a pane. It uses the alternate screen, cursor
/// moves, and colors. It sends a DA1, a CPR, and a DA2 query. The screen of the client
/// matches each frame of the program after each key, with the colors.
/// The program gets exactly one DA1 answer and one CPR answer, both from
/// the holder. The DA2 answer is `ESC [ > 76 ; 0 ; 0 c`. After a detach
/// and a new attach the screen of the program is the same, cell for
/// cell.
///
/// Falsification: in `PaneTask::output`, drop the answers of the grid
/// (the extend of `input`). The program then waits for its first answer,
/// and the wait for the first frame goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_screen_program_draws() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let prefix = fixture.target_prefix();
    let work = tempfile::TempDir::new().expect("the work directory must exist");
    let log = work.path().join("answers");
    let exe = std::env::current_exe().expect("the test binary must have a path");
    let mut first = client(
        &fixture,
        &[
            "terminal", "new", &prefix, "--name", "full", "--shell", "/bin/sh",
        ],
        &[],
    );
    wait_ready(&mut first, "ready");
    first.type_bytes(
        format!(
            "{CURSES_LOG}={} {} --exact curses_program --nocapture --test-threads 1\r",
            log.display(),
            exe.display()
        )
        .as_bytes(),
    );
    assert!(
        wait_frame(&mut first, 0, ""),
        "the first frame: {}",
        first.screen_text()
    );
    let answers = std::fs::read_to_string(&log).expect("the program must log its answers");
    assert_eq!(
        answers,
        format!(
            "DA1 {:?}\nCPR {:?}\nDA2 {:?}\nLATE {:?}\n",
            b"\x1b[?1;2c".to_vec(),
            b"\x1b[1;1R".to_vec(),
            b"\x1b[>76;0;0c".to_vec(),
            Vec::<u8>::new()
        ),
        "exactly one answer of each query, from the holder"
    );

    let mut keys = String::new();
    for key in ["a", "b", "c"] {
        first.type_bytes(key.as_bytes());
        keys.push_str(key);
        assert!(
            wait_frame(&mut first, keys.len(), &keys),
            "the frame after {key}: {}",
            first.screen_text()
        );
    }
    let before = first.state();
    let title = before.cell(0, 0).expect("the title cell").clone();
    assert!(title.style.bold, "the title is bold");
    assert_eq!(
        title.style.fg,
        lptr_grid::testing::Color::Basic(1),
        "the title is red"
    );
    let boxed = before.cell(9, 4).expect("the box cell").clone();
    assert_eq!(
        boxed.style.bg,
        lptr_grid::testing::Color::Basic(2),
        "the box is green"
    );

    first.type_bytes(DETACH);
    assert_eq!(first.wait_exit(PTY_BOUND).and_then(|s| s.code()), Some(0));

    let mut second = client(&fixture, &["terminal", "attach", &prefix, "full"], &[]);
    assert!(
        wait_frame(&mut second, 3, "abc"),
        "the frame after the attach"
    );
    let after = second.state();
    for row in 0..before.rows {
        assert_eq!(after.text(row), before.text(row), "row {row}");
        for col in 0..before.cols {
            assert_eq!(
                after.cell(col, row),
                before.cell(col, row),
                "cell {col},{row}"
            );
        }
    }
    second.type_bytes(b"q");
    // The program restores the cooked mode at its end. Keys that come
    // before that stay raw, so the test waits for the end first.
    assert!(
        second.wait_text("test result: ok", PTY_BOUND),
        "the program ends on q: {}",
        second.screen_text()
    );
    wait_ready(&mut second, "back");
    second.type_bytes(DETACH);
    assert_eq!(second.wait_exit(PTY_BOUND).and_then(|s| s.code()), Some(0));
}

/// Start `/bin/sh` in a new session under a client and wait for it.
fn new_shell(fixture: &Fixture, name: &str, env: &[(&str, &str)]) -> PtyClient {
    let prefix = fixture.target_prefix();
    let mut shell = client(
        fixture,
        &[
            "terminal", "new", &prefix, "--name", name, "--shell", "/bin/sh",
        ],
        env,
    );
    wait_ready(&mut shell, "ready");
    shell
}

/// Attach one client to a session with more arguments and wait for it.
fn attach(fixture: &Fixture, name: &str, extra: &[&str], env: &[(&str, &str)]) -> PtyClient {
    let prefix = fixture.target_prefix();
    let mut args = vec!["terminal", "attach", prefix.as_str(), name];
    args.extend_from_slice(extra);
    let mut attached = client(fixture, &args, env);
    wait_ready(&mut attached, "joined");
    attached
}

/// Assert that a client leaves within one second of a detach key. The
/// exit code is 0, and the terminal has the settings of the start.
fn assert_detaches(client: &mut PtyClient, keys: &[u8], cat: &Catalog, name: &str) {
    let modes = PtyClient::modes_of_new_pty();
    let pressed = Instant::now();
    client.type_bytes(keys);
    let status = client
        .wait_exit(Duration::from_secs(5))
        .expect("the client must end");
    assert!(
        pressed.elapsed() < Duration::from_secs(1),
        "the detach took {:?}",
        pressed.elapsed()
    );
    assert_eq!(status.code(), Some(0));
    assert_eq!(client.modes(), modes, "the terminal is back in its mode");
    let screen = client.screen_text();
    assert!(
        screen.contains(&cat.get1("msg-detached", "name", name)),
        "the return line: {screen}"
    );
}

/// Report whether a client stays attached after keys, for one second.
fn stays_attached(client: &mut PtyClient, keys: &[u8]) -> bool {
    client.type_bytes(keys);
    client.wait_exit(Duration::from_secs(1)).is_none() && client.running()
}

/// The detach key and its rules.
///
/// `ctrl-\` then `d` ends the client within one second with the exit
/// code 0. The terminal is then back in its mode. The hint line comes at
/// the attach and the bottom-row hint after the first key. The return
/// line comes after the detach. `ctrl-\` then `x` reaches the shell as two
/// bytes. `CSI 92;5u` then `d` detaches. The flag, the variable, and the
/// config key choose the sequence in that order, and `none` never
/// detaches. SIGTERM, SIGINT, SIGHUP, and SIGQUIT each end a client
/// through its handler. The terminal is then back in its mode.
///
/// Falsification: drop the `CSI <code>;5u` form of the matcher. That
/// case then stays attached, and its assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn detach_key_returns() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let cat = english();
    let name = "keys";

    let mut shell = new_shell(&fixture, name, &[]);
    let hint = cat.get2("msg-attach-hint", "name", name, "keys", "ctrl-\\,d");
    assert!(
        shell.raw_text().contains(&hint),
        "the hint line at the attach"
    );
    shell.type_bytes(b"\x1c");
    let pending = cat.get1("msg-detach-pending", "keys", "ctrl-\\,d");
    assert!(
        shell.wait_screen(PTY_BOUND, |state| state.text(state.rows - 1) == pending),
        "the bottom-row hint: {}",
        shell.screen_text()
    );
    assert_detaches(&mut shell, b"d", &cat, name);

    // A key that does not match sends both keys.
    let mut shell = attach(&fixture, name, &[], &[]);
    shell.type_bytes(b"stty -isig; od -c\r");
    std::thread::sleep(Duration::from_millis(300));
    shell.type_bytes(b"\x1cx\r\x04");
    assert!(
        shell.wait_text("034   x  \\n", PTY_BOUND),
        "the shell reads both bytes: {}",
        shell.screen_text()
    );
    shell.type_bytes(b"stty isig\r");
    wait_ready(&mut shell, "isig");
    assert_detaches(&mut shell, DETACH, &cat, name);

    // The CSI u form of ctrl-\ counts as the key.
    let mut shell = attach(&fixture, name, &[], &[]);
    assert_detaches(&mut shell, b"\x1b[92;5ud", &cat, name);

    // The flag chooses the sequence.
    let mut shell = attach(
        &fixture,
        name,
        &["--detach-keys", "ctrl-a,q"],
        &[("LPTR_DETACH_KEYS", "ctrl-e,e")],
    );
    assert!(
        stays_attached(&mut shell, DETACH),
        "the flag replaces the default"
    );
    assert!(
        stays_attached(&mut shell, b"\x05e"),
        "the flag beats the variable"
    );
    assert_detaches(&mut shell, b"\x01q", &cat, name);

    // The variable beats the config key.
    std::fs::write(
        fixture.controllers[0].dir().join("config.toml"),
        "[terminal]\ndetach_keys = \"ctrl-b,z\"\n",
    )
    .expect("the config file must be written");
    let mut shell = attach(&fixture, name, &[], &[("LPTR_DETACH_KEYS", "ctrl-e,e")]);
    assert!(
        stays_attached(&mut shell, b"\x02z"),
        "the variable beats the config key"
    );
    assert_detaches(&mut shell, b"\x05e", &cat, name);

    // The config key chooses the sequence without a flag or a variable.
    let mut shell = attach(&fixture, name, &[], &[]);
    assert!(
        stays_attached(&mut shell, DETACH),
        "the config key replaces the default"
    );
    assert_detaches(&mut shell, b"\x02z", &cat, name);

    // `none` never detaches.
    let mut shell = attach(&fixture, name, &[], &[("LPTR_DETACH_KEYS", "none")]);
    assert!(stays_attached(&mut shell, DETACH), "none never detaches");
    assert!(
        stays_attached(&mut shell, b"\x1b[92;5ud"),
        "none never detaches"
    );
    drop(shell);

    // Each signal that ends a client runs its handler. The client exits
    // with the error code, not by the signal. The terminal is then back
    // in its mode.
    for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT] {
        let mut shell = attach(&fixture, name, &[], &[]);
        // SAFETY: `kill` takes two numbers. The process is the child of
        // this test.
        unsafe {
            libc::kill(shell.pid(), signal);
        }
        let status = shell
            .wait_exit(PTY_BOUND)
            .expect("the client must end on the signal");
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            None,
            "the handler of signal {signal} ends the client"
        );
        assert_eq!(status.code(), Some(1), "signal {signal}");
        assert_eq!(
            shell.modes(),
            PtyClient::modes_of_new_pty(),
            "the terminal is back in its mode after signal {signal}"
        );
    }
}

/// The end of the local terminal input detaches the client.
///
/// In raw mode a terminal gives no end of input: `ctrl-d` is one more
/// key. The input ends only when the terminal hangs up. A read then fails
/// with EIO on Linux and gives 0 bytes on macOS. The client takes both as
/// the end of its input.
///
/// The client reads its keys from a pty of its own and draws on the pty
/// of the screen. The test closes the master end of the key pty. That pty
/// is no controlling terminal, so no SIGHUP comes. The end of the input
/// alone thus ends the attach. The client leaves within one second with
/// the exit code 0. The screen shows the return line, the alternate
/// screen is gone, and the cursor shows. Within one second of the exit,
/// the holder counts no attached client, and the session runs on. The key
/// pty is gone, so the test reads no settings of it.
///
/// Falsification: let the end of the input give no detach in the attach
/// loop. The client then stays attached, and the exit assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn end_of_input_detaches() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let cat = english();
    let name = "hangup";
    let started = new_detached(&fixture, &["--name", name, "--shell", "/bin/sh"]).await;
    assert_eq!(started.code, 0, "the start must pass: {}", started.stderr);
    let prefix = fixture.target_prefix();
    let mut shell = PtyClient::spawn_with_input_pty(
        fixture.controllers[0].dir(),
        &["terminal", "attach", &prefix, name],
        &[],
        80,
        24,
    );
    wait_ready(&mut shell, "joined");
    assert_eq!(holder_attached(&fixture, name).await, Some(1));

    let hung_up = Instant::now();
    shell.hang_up_input();
    let status = shell
        .wait_exit(Duration::from_secs(5))
        .expect("the client must end at the end of its input");
    let took = hung_up.elapsed();
    assert!(
        took < Duration::from_secs(1),
        "the client left after {took:?}"
    );
    assert_eq!(status.code(), Some(0), "the end of the input is a detach");
    let screen = shell.screen_text();
    assert!(
        screen.contains(&cat.get1("msg-detached", "name", name)),
        "the return line: {screen}"
    );
    assert_eq!(
        shell.screen_modes() & lptr_grid::mode::ALTERNATE_SCREEN,
        0,
        "the alternate screen is gone"
    );
    assert!(shell.cursor_visible(), "the cursor shows");

    let left = Instant::now();
    let deadline = left + Duration::from_secs(5);
    while holder_attached(&fixture, name).await != Some(0) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let took = left.elapsed();
    assert_eq!(
        holder_attached(&fixture, name).await,
        Some(0),
        "the client must leave the Target"
    );
    assert!(
        took < Duration::from_secs(1),
        "the client left the Target after {took:?}"
    );
    let list = list_json(&fixture).await;
    assert_eq!(list["sessions"][0]["name"], name, "the session runs on");
}

/// A hangup of the one terminal of a client that gets no SIGHUP detaches
/// the client without a panic.
///
/// The standard input, output, and error of the client share one pty. The
/// pty is not the controlling terminal of the client. This is the case of
/// a client that is not the session leader, under a shell that forwards no
/// SIGHUP. The test closes the master end, and the kernel hangs the pty
/// up. No SIGHUP comes. The read of the keys ends, and the client takes
/// the detach path. Its return line then goes to a terminal that refuses
/// every write. The client ignores the failed write. It ends within one
/// second with the exit code 0 of the detach path. A panic gives the code
/// 101. No output of the client holds panic text. The panic message of a
/// failed write would go to the dead pty. The exit code is thus the
/// visible sign of a panic. Within one second of the exit, the holder
/// counts no attached client, and the session runs on.
///
/// Falsification: print the return line of the detach with `eprintln!`.
/// The failed write then panics, and the exit code assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hangup_without_sighup_detaches() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let name = "nosighup";
    let started = new_detached(&fixture, &["--name", name, "--shell", "/bin/sh"]).await;
    assert_eq!(started.code, 0, "the start must pass: {}", started.stderr);
    let prefix = fixture.target_prefix();
    let mut shell = PtyClient::spawn_without_control(
        fixture.controllers[0].dir(),
        &["terminal", "attach", &prefix, name],
        &[],
        80,
        24,
    );
    wait_ready(&mut shell, "joined");
    assert_eq!(holder_attached(&fixture, name).await, Some(1));

    let hung_up = Instant::now();
    shell.hang_up();
    let status = shell
        .wait_exit(Duration::from_secs(5))
        .expect("the client must end at the hangup");
    let took = hung_up.elapsed();
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        None,
        "no signal ends the client"
    );
    assert_ne!(status.code(), Some(101), "the client must not panic");
    assert_eq!(status.code(), Some(0), "the hangup is a detach");
    assert!(
        took < Duration::from_secs(1),
        "the client left after {took:?}"
    );
    let output = shell.raw_text();
    assert!(
        !output.contains("panicked") && !output.contains("RUST_BACKTRACE"),
        "no panic text: {output}"
    );

    let left = Instant::now();
    let deadline = left + Duration::from_secs(5);
    while holder_attached(&fixture, name).await != Some(0) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let took = left.elapsed();
    assert_eq!(
        holder_attached(&fixture, name).await,
        Some(0),
        "the client must leave the Target"
    );
    assert!(
        took < Duration::from_secs(1),
        "the client left the Target after {took:?}"
    );
    let list = list_json(&fixture).await;
    assert_eq!(list["sessions"][0]["name"], name, "the session runs on");
}

/// The paste of [`leaving_behind_a_paste_frees_the_target`]: more than the
/// whole way of the keys to a pane holds.
const PASTE_BYTES: usize = 4 * 1024 * 1024;

/// The paste of [`detach_returns_behind_an_unread_paste`].
///
/// It is more than the way of the keys to a pane holds. It is also more
/// than the earlier limit of 8 MiB on the keys that wait in the client.
const LARGE_PASTE_BYTES: usize = 12 * 1024 * 1024;

/// A detach returns within one second also behind a paste that the pane
/// never reads.
///
/// The shell puts the pty of the pane in raw mode and runs `sleep`, so
/// nothing reads the keys. The client gets a paste of 12 MiB and then the
/// detach key. The paste fills the way to the pane, and the `detach`
/// message waits behind it. The keys that wait in the client have no
/// limit. The client thus reads the whole paste and the detach key. It
/// leaves within one second of the detach key. The exit code is 0, the
/// return line shows, and the terminal is back in its mode.
///
/// Falsification: drop the bounded wait for `detached` (the `detach_wait`
/// branch of the attach loop). The client then waits for an answer that
/// never comes, and the exit assertion goes RED. Let the attach loop read
/// no keys while 8 MiB of keys wait. The client then never reads the
/// detach key, and the assertion on the whole paste goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn detach_returns_behind_an_unread_paste() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let cat = english();
    let name = "paste";
    let mut shell = new_shell(&fixture, name, &[]);
    shell.type_bytes(b"stty raw -echo; printf 'stuck-%d' $((6*7)); exec sleep 1000\r");
    assert!(
        shell.wait_text("stuck-42", PTY_BOUND),
        "the pane must stop reading: {}",
        shell.screen_text()
    );
    let modes = PtyClient::modes_of_new_pty();
    let mut keys = vec![b'p'; LARGE_PASTE_BYTES];
    keys.extend_from_slice(DETACH);
    let typed = shell.type_in_background(keys);
    let pressed = typed
        .recv_timeout(PTY_BOUND)
        .expect("the client must read the whole paste and the detach key");
    let status = shell
        .wait_exit(Duration::from_secs(5))
        .expect("the client must end without the answer");
    assert!(
        pressed.elapsed() < Duration::from_secs(1),
        "the detach took {:?}",
        pressed.elapsed()
    );
    assert_eq!(status.code(), Some(0));
    assert_eq!(shell.modes(), modes, "the terminal is back in its mode");
    let screen = shell.screen_text();
    assert!(
        screen.contains(&cat.get1("msg-detached", "name", name)),
        "the return line: {screen}"
    );
}

/// The number of attached clients of one session in the list of the
/// holder of the Target.
async fn holder_attached(fixture: &Fixture, name: &str) -> Option<u32> {
    let mut connection = lptr_cap_terminal::client::connect(fixture.target.dir())
        .await
        .expect("the holder must answer");
    connection
        .send(&SessionMsg::SessionList { controller: None })
        .await
        .expect("the request must go out");
    match connection.recv().await {
        Ok(SessionMsg::Sessions { list, .. }) => list
            .into_iter()
            .find(|summary| summary.name == name)
            .map(|summary| summary.attached),
        other => panic!("the list must come: {other:?}"),
    }
}

/// A client that leaves behind an unread paste leaves the Target within
/// one second.
///
/// A session starts without a client, and the list of the holder shows no
/// attached client. A `terminal attach` client joins, and the list shows
/// one. The shell puts the pty in raw mode and runs `sleep`, so nothing
/// reads the keys. The client gets a paste of 4 MiB and the detach key. It
/// leaves by itself behind the paste with the exit code 0, and its
/// connection to the Controller closes. The relay of the Controller then
/// waits for the credit of the Target. Within one second of the exit of
/// the client, the list of the holder shows no attached client again. The
/// shell still runs, and the list of the command line agrees.
///
/// Falsification: drop the watch of the client connection from the
/// credit wait of `relay_attach`. The stream then stays open, the Target
/// keeps the client, and the one-second assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leaving_behind_a_paste_frees_the_target() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let name = "left";
    let started = new_detached(&fixture, &["--name", name, "--shell", "/bin/sh"]).await;
    assert_eq!(started.code, 0, "the start must pass: {}", started.stderr);
    assert_eq!(holder_attached(&fixture, name).await, Some(0));
    let mut shell = attach(&fixture, name, &[], &[]);
    assert_eq!(holder_attached(&fixture, name).await, Some(1));
    shell.type_bytes(b"stty raw -echo; printf 'stuck-%d' $((6*7)); exec sleep 1000\r");
    assert!(
        shell.wait_text("stuck-42", PTY_BOUND),
        "the pane must stop reading: {}",
        shell.screen_text()
    );
    let mut keys = vec![b'p'; PASTE_BYTES];
    keys.extend_from_slice(DETACH);
    let typed = shell.type_in_background(keys);
    typed
        .recv_timeout(PTY_BOUND)
        .expect("the client must read the whole paste and the detach key");
    let status = shell
        .wait_exit(Duration::from_secs(5))
        .expect("the client must end without the answer");
    let left = Instant::now();
    assert_eq!(status.code(), Some(0));

    let deadline = left + Duration::from_secs(5);
    while holder_attached(&fixture, name).await != Some(0) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let took = left.elapsed();
    assert_eq!(
        holder_attached(&fixture, name).await,
        Some(0),
        "the client must leave the Target"
    );
    assert!(
        took < Duration::from_secs(1),
        "the client left the Target after {took:?}"
    );
    let list = list_json(&fixture).await;
    assert_eq!(list["sessions"][0]["name"], name, "the session runs on");
    assert_eq!(list["sessions"][0]["attached"], 0);
}

/// A new attach shows the output of the time away.
///
/// The client runs `sleep 3` and then an echo, and detaches at once.
/// Five seconds later a new attach shows the echo without a new command.
///
/// Falsification: let the holder send no snapshot at an attach (drop the
/// `send_snapshot` call of the attach command). The client then has no
/// replica and draws nothing. The first wait for the shell goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reattach_shows_time_away() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let cat = english();
    let mut shell = new_shell(&fixture, "away", &[]);
    shell.type_bytes(b"sleep 3; echo done-$((6*7))\r");
    assert_detaches(&mut shell, DETACH, &cat, "away");
    std::thread::sleep(Duration::from_secs(5));
    let prefix = fixture.target_prefix();
    let mut back = client(&fixture, &["terminal", "attach", &prefix, "away"], &[]);
    assert!(
        back.wait_text("done-42", PTY_BOUND),
        "the output of the time away: {}",
        back.screen_text()
    );
    back.type_bytes(DETACH);
    assert_eq!(back.wait_exit(PTY_BOUND).and_then(|s| s.code()), Some(0));
}

/// The exit of the shell ends the terminal session.
///
/// Two clients attach. The process list of the Target shows the session
/// as one entry with its shell PID. The shell of one exits with code 4.
/// Both clients print the end line and exit with code 0. The list no
/// longer shows the session, and the process list shows no process.
///
/// Falsification: let the pane task close the queues of the clients
/// without `session_exit`. The relay then reports `holder_lost` at the
/// end of the holder connection, and the exit code assertion goes RED.
/// Let `ProcessRegistry::rows` leave the mirror out: the entry before the
/// exit is missing. Let the feed of the mirror pass over
/// `session_removed`: the entry stays after the exit. Each goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shell_exit_ends_session() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let cat = english();
    let mut first = new_shell(&fixture, "ending", &[]);
    let mut second = attach(&fixture, "ending", &[], &[]);
    let before = list_json(&fixture).await;
    let sessions = before["sessions"]
        .as_array()
        .expect("the list holds sessions");
    assert_eq!(sessions.len(), 1, "the session is in the list first");
    assert_eq!(sessions[0]["name"], "ending");
    let shell = sessions[0]["shell_pid"]
        .as_i64()
        .and_then(|pid| i32::try_from(pid).ok())
        .expect("the list names the shell");
    assert!(common::holders::alive(shell), "the shell runs first");
    let before = fixture.target_run(&["process", "list", "--json"]).await;
    let before: serde_json::Value =
        serde_json::from_slice(&before.stdout).expect("the list must be JSON");
    let rows = before["processes"]
        .as_array()
        .expect("the list holds processes");
    assert_eq!(
        rows.len(),
        1,
        "the registry holds the session first: {before}"
    );
    assert_eq!(rows[0]["id"], sessions[0]["id"], "the entry is the session");
    assert_eq!(rows[0]["kind"], "terminal");
    assert_eq!(rows[0]["pid"], shell, "the entry names the shell");
    first.type_bytes(b"exit 4\r");
    let line = cat.getn1("msg-session-ended-code", "code", 4);
    for client in [&mut first, &mut second] {
        let status = client.wait_exit(PTY_BOUND).expect("the client must end");
        assert_eq!(status.code(), Some(0));
        assert!(client.screen_text().contains(&line), "the end line");
    }
    let names = list_json(&fixture).await["sessions"]
        .as_array()
        .expect("the list holds sessions")
        .len();
    assert_eq!(names, 0, "the session left the list");
    assert!(
        common::holders::wait_until(PTY_BOUND, || !common::holders::alive(shell)),
        "the shell process is gone"
    );
    let processes = fixture.controller_run(0, &["process", "list"]).await;
    assert_eq!(processes.code, 0);
    let target_processes = fixture.target_run(&["process", "list", "--json"]).await;
    let json: serde_json::Value =
        serde_json::from_slice(&target_processes.stdout).expect("the list must be JSON");
    assert_eq!(
        json["processes"],
        serde_json::json!([]),
        "no process remains"
    );
}

/// The echo of a key reaches the client within 200 milliseconds.
///
/// Over Local, the client types 100 keys with a pause between them. The
/// time runs from the write of each key to its echo on the screen of the
/// client. At the 95th percentile it stays under 200 milliseconds.
///
/// Falsification: add a sleep of 250 milliseconds to each frame of the
/// client. The percentile then passes the bound, and the assertion goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn echo_latency() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let mut shell = new_shell(&fixture, "echo", &[]);
    let typed: String = "0123456789".repeat(10);
    let mut times = Vec::with_capacity(typed.len());
    for count in 1..=typed.len() {
        let started = Instant::now();
        shell.type_bytes(&typed.as_bytes()[count - 1..count]);
        let prefix = &typed[..count];
        assert!(
            shell.wait_screen(PTY_BOUND, |state| {
                let joined: String = (0..state.rows).map(|row| state.text(row)).collect();
                joined.contains(prefix)
            }),
            "the echo of key {count}"
        );
        times.push(started.elapsed());
        std::thread::sleep(Duration::from_millis(20));
    }
    times.sort();
    let p95 = times[times.len() * 95 / 100 - 1];
    assert!(
        p95 < Duration::from_millis(200),
        "the 95th percentile is {p95:?}"
    );
    shell.type_bytes(b"\x15");
    shell.type_bytes(DETACH);
    assert_eq!(shell.wait_exit(PTY_BOUND).and_then(|s| s.code()), Some(0));
}

/// The variable that turns this test binary into the view program.
const VIEW_LOG: &str = "LPTR_TEST_VIEW_LOG";

/// The signs of the pattern of the view program.
const SIGNS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// The text of one row of the pattern. No two nearby cells match.
fn pattern_row(row: usize, cols: usize) -> String {
    (0..cols)
        .map(|col| char::from(SIGNS[(col + 11 * row) % SIGNS.len()]))
        .collect()
}

/// Read one byte of the standard input, or nothing at its end.
fn read_byte() -> Option<u8> {
    let mut byte = [0u8; 1];
    match std::io::Read::read(&mut std::io::stdin(), &mut byte) {
        Ok(1) => Some(byte[0]),
        _ => None,
    }
}

/// The view program: a full-screen program that the view case drives.
///
/// It runs only when the variable names a log file. It fills the pane
/// with the pattern on the alternate screen. Each key then runs one
/// command:
///
/// - `a` and `b` move the cursor to column 90 and row 28, or to column 50
///   and row 10.
/// - `h` and `s` hide and show the cursor.
/// - `u` sets the cursor style of a steady underline.
/// - `m` turns on the mouse reports in the SGR form, and `x` goes back
///   to the X10 form.
/// - ESC starts a mouse report. The program writes each report to the
///   log, one line each.
/// - `q` ends the program.
#[test]
fn view_program() {
    let Some(log) = std::env::var_os(VIEW_LOG) else {
        return;
    };
    // SAFETY: `termios` holds plain numbers and arrays. A zeroed value of
    // that shape is valid, and `tcgetattr` writes every field.
    let mut saved: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `saved` is a live local of the shape that `tcgetattr` writes.
    assert_eq!(unsafe { libc::tcgetattr(0, &mut saved) }, 0);
    let mut raw = saved;
    // SAFETY: `raw` is a live local of the shape that `cfmakeraw` changes.
    unsafe { libc::cfmakeraw(&mut raw) };
    // SAFETY: `raw` is a live local of the shape that `tcsetattr` reads.
    assert_eq!(unsafe { libc::tcsetattr(0, libc::TCSANOW, &raw) }, 0);
    // SAFETY: `winsize` holds four plain numbers. A zeroed value of that
    // shape is valid, and TIOCGWINSZ writes every field.
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: `size` is a live local of the shape that TIOCGWINSZ writes.
    assert_eq!(
        unsafe { libc::ioctl(0, libc::TIOCGWINSZ as _, &mut size) },
        0
    );

    let mut screen = b"\x1b[?1049h\x1b[H\x1b[2J".to_vec();
    for row in 0..usize::from(size.ws_row) {
        screen.extend_from_slice(format!("\x1b[{};1H", row + 1).as_bytes());
        screen.extend_from_slice(pattern_row(row, usize::from(size.ws_col)).as_bytes());
    }
    screen.extend_from_slice(b"\x1b[1;1H");
    let mut out = std::io::stdout();
    let _ = std::io::Write::write_all(&mut out, &screen);
    let _ = std::io::Write::flush(&mut out);
    let mut reports = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log)
        .expect("the log must open");

    while let Some(key) = read_byte() {
        let answer: &[u8] = match key {
            b'a' => b"\x1b[29;91H",
            b'b' => b"\x1b[11;51H",
            b'h' => b"\x1b[?25l",
            b's' => b"\x1b[?25h",
            b'u' => b"\x1b[4 q",
            b'm' => b"\x1b[?1000h\x1b[?1006h",
            b'x' => b"\x1b[?1006l",
            b'q' => break,
            0x1b => {
                let mut report = vec![0x1b];
                report.extend(read_byte());
                match read_byte() {
                    Some(b'<') => {
                        report.push(b'<');
                        while let Some(byte) = read_byte() {
                            report.push(byte);
                            if matches!(byte, b'M' | b'm') {
                                break;
                            }
                        }
                    }
                    Some(b'M') => {
                        report.push(b'M');
                        for _ in 0..3 {
                            report.extend(read_byte());
                        }
                    }
                    other => report.extend(other),
                }
                let _ = std::io::Write::write_all(&mut reports, format!("{report:?}\n").as_bytes());
                b""
            }
            _ => b"",
        };
        let _ = std::io::Write::write_all(&mut out, answer);
        let _ = std::io::Write::flush(&mut out);
    }
    let _ = std::io::Write::write_all(
        &mut out,
        b"\x1b[?1000l\x1b[?1006l\x1b[0 q\x1b[?25h\x1b[?1049l",
    );
    let _ = std::io::Write::flush(&mut out);
    // SAFETY: `saved` holds the settings of the start.
    unsafe { libc::tcsetattr(0, libc::TCSANOW, &saved) };
}

/// Wait until a screen shows the 100 by 30 pattern pane at an offset.
///
/// The cells outside the pane must be blank. With a cursor, the screen
/// cursor must stand at that place (column, row) and be visible. Without
/// one, the screen cursor must be hidden. One state must meet the text,
/// the place, and the visibility, so a late frame cannot pass the check.
fn wait_view(client: &mut PtyClient, offset: (usize, usize), cursor: Option<(u16, u16)>) -> bool {
    client.wait_screen(PTY_BOUND, |state| {
        (0..state.rows).all(|row| {
            let pane_row = offset.1 + row;
            let expected = if pane_row < 30 {
                let end = (offset.0 + state.cols).min(100);
                pattern_row(pane_row, 100)[offset.0..end].to_string()
            } else {
                String::new()
            };
            state.text(row) == expected
        }) && cursor.is_none_or(|(col, row)| state.cursor == (usize::from(col), usize::from(row)))
            && state.modes.contains(&"cursor") == cursor.is_some()
    })
}

/// Wait until a log file holds a number of lines, and return them.
fn wait_lines(path: &std::path::Path, count: usize) -> Vec<String> {
    let deadline = Instant::now() + PTY_BOUND;
    loop {
        let lines: Vec<String> = std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect();
        if lines.len() >= count || Instant::now() >= deadline {
            return lines;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A client of another size shows the part of the pane that it can.
///
/// Client B attaches at 60 by 20, and a second B at 140 by 40. Client A
/// then attaches at 100 by 30. The last interactive attach owns the size,
/// so A keeps it. The view program fills the pane with a pattern.
///
/// - The cursor is at column 90 and row 28. B at 60 by 20 then shows the
///   columns 40 to 99 and the rows 10 to 29. That is the far-edge rule.
/// - The cursor at column 50 and row 10 fits in B at 60 by 20. The view
///   then starts at the top left. With a pane of less than two views,
///   the tmux rule never centers the cursor.
/// - A hidden cursor gives the top-left part.
/// - B at 140 by 40 shows the pane at the top left. The cells outside the
///   pane are blank, also where an earlier frame drew text.
/// - The cursor style of the pane reaches both B terminals. After the
///   detach they have the default style again.
/// - A mouse click of B reaches the pane at the local cell plus the view
///   offset. The case sends the SGR form and the X10 form. A click
///   outside the pane goes nowhere.
///
/// Falsification: in `translate` of `attach/mouse.rs`, skip the offset.
/// The SGR click then reaches the pane at the local cell, and the report
/// assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn other_size_view() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let prefix = fixture.target_prefix();
    let started = fixture
        .controller_run(
            0,
            &[
                "terminal", "new", &prefix, "-d", "--name", "view", "--shell", "/bin/sh",
            ],
        )
        .await;
    assert_eq!(started.code, 0, "the start must pass: {}", started.stderr);
    let dir = fixture.controllers[0].dir();
    let args = ["terminal", "attach", prefix.as_str(), "view"];
    let mut small = PtyClient::spawn(dir, &args, &[], 60, 20);
    wait_ready(&mut small, "small");
    let mut large = PtyClient::spawn(dir, &args, &[], 140, 40);
    wait_ready(&mut large, "large");
    // While the pane is 140 by 40, text lands outside the later pane.
    large.type_bytes(b"printf '\\033[35;120H%s\\033[1;1H' ST$((6*7))ALE\r");
    assert!(
        large.wait_screen(PTY_BOUND, |state| state.text(34).contains("ST42ALE")),
        "the text outside the later pane: {}",
        large.screen_text()
    );
    let mut owner = PtyClient::spawn(dir, &args, &[], 100, 30);
    wait_ready(&mut owner, "owner");

    let work = tempfile::TempDir::new().expect("the work directory must exist");
    let log = work.path().join("reports");
    let exe = std::env::current_exe().expect("the test binary must have a path");
    owner.type_bytes(
        format!(
            "{VIEW_LOG}={} {} --exact view_program --nocapture --test-threads 1\r",
            log.display(),
            exe.display()
        )
        .as_bytes(),
    );
    assert!(
        wait_view(&mut owner, (0, 0), Some((0, 0))),
        "the owner shows the whole pane: {}",
        owner.screen_text()
    );

    owner.type_bytes(b"a");
    assert!(
        wait_view(&mut small, (40, 10), Some((50, 18))),
        "B at 60 by 20 ends at the far edges: {}",
        small.screen_text()
    );
    assert!(
        wait_view(&mut large, (0, 0), Some((90, 28))),
        "B at 140 by 40 shows the pane at the top left: {}",
        large.screen_text()
    );
    owner.type_bytes(b"b");
    assert!(
        wait_view(&mut small, (0, 0), Some((50, 10))),
        "the cursor fits in B at 60 by 20: {}",
        small.screen_text()
    );
    owner.type_bytes(b"a");
    assert!(wait_view(&mut small, (40, 10), Some((50, 18))));
    owner.type_bytes(b"h");
    assert!(
        wait_view(&mut small, (0, 0), None),
        "a hidden cursor gives the top-left part: {}",
        small.screen_text()
    );
    assert!(
        wait_view(&mut large, (0, 0), None),
        "B at 140 by 40 hides the cursor: {}",
        large.screen_text()
    );
    owner.type_bytes(b"s");
    assert!(wait_view(&mut small, (40, 10), Some((50, 18))));

    owner.type_bytes(b"u");
    for client in [&mut small, &mut large] {
        assert!(
            common::holders::wait_until(PTY_BOUND, || {
                client.cursor_style() == lptr_grid::CursorStyle::SteadyUnderline
            }),
            "the cursor style of the pane reaches B"
        );
    }

    let tracking = lptr_grid::mode::MOUSE_NORMAL;
    let sgr = lptr_grid::mode::MOUSE_SGR;
    owner.type_bytes(b"m");
    for client in [&mut small, &mut large] {
        assert!(
            common::holders::wait_until(PTY_BOUND, || {
                client.screen_modes() & (tracking | sgr) == tracking | sgr
            }),
            "B takes the SGR mouse mode"
        );
    }
    small.type_bytes(b"\x1b[<0;5;3M\x1b[<0;5;3m");
    assert_eq!(wait_lines(&log, 2).len(), 2, "two SGR reports");
    owner.type_bytes(b"x");
    for client in [&mut small, &mut large] {
        assert!(
            common::holders::wait_until(PTY_BOUND, || {
                client.screen_modes() & (tracking | sgr) == tracking
            }),
            "B takes the X10 mouse mode"
        );
    }
    small.type_bytes(&[0x1b, b'[', b'M', 32, 32 + 5, 32 + 3]);
    assert_eq!(wait_lines(&log, 3).len(), 3, "the X10 report");
    // Column 120 is outside the pane, so that click goes nowhere.
    large.type_bytes(&[0x1b, b'[', b'M', 32, 32 + 120, 32 + 5]);
    large.type_bytes(&[0x1b, b'[', b'M', 32, 32 + 10, 32 + 5]);
    let reports = wait_lines(&log, 4);
    let expected: Vec<String> = [
        b"\x1b[<0;45;13M".to_vec(),
        b"\x1b[<0;45;13m".to_vec(),
        vec![0x1b, b'[', b'M', 32, 32 + 45, 32 + 13],
        vec![0x1b, b'[', b'M', 32, 32 + 10, 32 + 5],
    ]
    .iter()
    .map(|report| format!("{report:?}"))
    .collect();
    assert_eq!(
        reports, expected,
        "each click at the local cell plus the view offset"
    );

    owner.type_bytes(b"q");
    for client in [&mut small, &mut large, &mut owner] {
        client.type_bytes(DETACH);
        assert_eq!(client.wait_exit(PTY_BOUND).and_then(|s| s.code()), Some(0));
    }
    for client in [&mut small, &mut large] {
        assert_eq!(
            client.cursor_style(),
            lptr_grid::CursorStyle::Default,
            "the detach restores the default cursor style"
        );
    }
}

/// Each bell of the pane rings the local terminal once.
///
/// The shell prints three bells and a title that ends with a BEL. The
/// terminal of the client gets three bells: the end of a title is no
/// bell.
///
/// Falsification: in `ring` of `attach/mod.rs`, write one bell for any
/// number. The terminal then gets one bell, and the count assertion goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bells_ring_the_terminal() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let mut shell = new_shell(&fixture, "bells", &[]);
    assert_eq!(shell.bells(), 0, "no bell before the test");
    shell.type_bytes(b"printf '\\007\\007\\033]2;title\\007\\007'; echo rung-$((6*7))\r");
    assert!(
        shell.wait_text("rung-42", PTY_BOUND),
        "the shell must answer: {}",
        shell.screen_text()
    );
    assert_eq!(shell.bells(), 3, "one bell for each bell of the pane");
    shell.type_bytes(DETACH);
    assert_eq!(shell.wait_exit(PTY_BOUND).and_then(|s| s.code()), Some(0));
}

/// A capture of every log line of the test process.
#[derive(Clone, Default)]
struct LogSink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl LogSink {
    /// The whole capture as text.
    fn text(&self) -> String {
        let bytes = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// The lines of one message that hold every one of some fields.
    fn lines_of(&self, message: &str, fields: &[&str]) -> Vec<String> {
        let head = format!(": {message} ");
        self.text()
            .lines()
            .filter(|line| line.contains(&head) && fields.iter().all(|field| line.contains(field)))
            .map(str::to_string)
            .collect()
    }

    /// Wait until the capture holds a number of lines of one message.
    async fn wait_lines(&self, message: &str, fields: &[&str], count: usize) -> Vec<String> {
        let deadline = Instant::now() + PTY_BOUND;
        loop {
            let lines = self.lines_of(message, fields);
            if lines.len() >= count || Instant::now() >= deadline {
                return lines;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

impl std::io::Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The text that the keys, the output, and the command texts of the log
/// case carry. No log line may hold it.
const CONTENT_MARKER: &str = "qz7-content-marker";

/// Count the `pause` events of an event log of the attach client.
fn pauses_in(path: &std::path::Path) -> usize {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| data_encoding::BASE64.decode(line.as_bytes()).ok())
        .filter(|body| matches!(decode(body), Ok(SessionMsg::Pause { .. })))
        .count()
}

/// The debug log holds no content, and one line per logged event.
///
/// The log of the test process captures both Services at the debug
/// level. The keys, the output, and every command text carry a marker.
/// Session `logs` starts on the pty harness and enters its shell (the
/// flow of `new_enters_the_shell`). A control client attaches and leaves.
/// The terminal of the harness stalls during a large output, so the
/// holder pauses it; the client then detaches. Session `side` starts with
/// `-d` and `/bin/sh`. A synchronous exec in `logs` ends with 3 (the flow
/// of `sync_in_pane_directory`). Its first word is a secret assignment,
/// `TOKEN=<marker>`. An asynchronous exec ends with 5, and its
/// result read gives the output (the flow of `async_handle_and_result`).
/// A second asynchronous exec runs when both sessions stop. A third
/// synchronous exec traps SIGTERM, and Ctrl-C of its command line closes
/// its stream before its exit. The trap ends the child with 7 one second
/// later.
///
/// Expected: no line holds the marker, and no command output does on
/// its error stream. Each start and each end of the two sessions has one
/// line. That line holds the session ID and the file name of the shell.
/// Each attach and each detach has one line. That line holds the session
/// ID, the short ID of the Controller, and the kind. `-d` gives no
/// attach. Each pause that the client received has one line. Each exec
/// child has one start line with the peer, the child ID, and the byte
/// length alone. No start line holds a word of the command. The child
/// has one end line with its real end: code 3, code 5, code 7, or
/// signal 15. The child that ran when its session stopped gives signal
/// 15: the group rule ends it. The child whose stream closed first gives
/// code 7.
///
/// Falsification: drop the `log_session_end` call of the mirror feed. The
/// end lines stay missing, and their count goes RED. Let the drop of
/// `AttachLog` write nothing. The detach count goes RED. Let
/// `SessionTable::remove` drop the running children of a session. The
/// child of a stopped session then has no end line, and the signal 15
/// count goes RED. Log the whole command text in the exec start line. The
/// marker check goes RED. Put the first word back in the exec start line.
/// The marker check and the field check go RED. Let the feed write the
/// end lines of asynchronous children only. The child whose stream closed
/// first then has no end line, and the code 7 count goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn logs_hold_no_content() {
    use tracing_subscriber::util::SubscriberInitExt;

    let sink = LogSink::default();
    let writer = sink.clone();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new("debug"))
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish()
        .try_init()
        .expect("the case sets the only log capture of its process");

    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let prefix = fixture.target_prefix();
    let peer = format!("peer={}", fixture.controllers[0].short_id());
    let events = tempfile::TempDir::new().expect("the directory must exist");
    let event_log = events.path().join("events.b64");
    let event_log_text = event_log.display().to_string();
    let mut stderr = Vec::new();

    // Enter a new session. The keys and their echo hold the marker.
    let mut shell = client(
        &fixture,
        &["terminal", "new", &prefix, "--name", "logs"],
        &[(lptr::attach::EVENT_LOG_VAR, event_log_text.as_str())],
    );
    shell.type_bytes(format!("echo {CONTENT_MARKER}-key-$((6*7))\r").as_bytes());
    assert!(
        shell.wait_text(&format!("{CONTENT_MARKER}-key-42"), PTY_BOUND),
        "the shell must answer: {}",
        shell.screen_text()
    );

    // A control client attaches, reads its snapshot, and leaves.
    let (mut reader, mut writer) = open_connection(fixture.controllers[0].dir())
        .await
        .expect("the Controller must answer");
    let params = encode_body(&TerminalAttachParams {
        point: prefix.clone(),
        session: "logs".to_string(),
        cols: None,
        rows: None,
        control: true,
        network: None,
    })
    .expect("the params must encode");
    send_request(&mut writer, CMD_TERMINAL_ATTACH, &params)
        .await
        .expect("the request must go out");
    loop {
        let message = tokio::time::timeout(Duration::from_secs(5), read_server_msg(&mut reader))
            .await
            .expect("an event must come")
            .expect("the stream must stay open");
        let ServerMsg::Update { body } = message else {
            panic!("the stream must carry updates: {message:?}");
        };
        if matches!(decode(&body), Ok(SessionMsg::Snapshot { .. })) {
            break;
        }
    }
    drop(writer);
    drop(reader);

    // The terminal of the harness stalls during a large output.
    shell.type_bytes(format!("seq 1 2000000; echo {CONTENT_MARKER}-end-$((6*7))\r").as_bytes());
    shell.hold_reads(true);
    tokio::time::sleep(lptr_cap_terminal::holder::pane::PAUSE_AFTER + Duration::from_secs(5)).await;
    shell.hold_reads(false);
    assert!(
        shell.wait_text(&format!("{CONTENT_MARKER}-end-42"), Duration::from_secs(60)),
        "the client must resume: {}",
        shell.screen_text()
    );
    shell.type_bytes(DETACH);
    let status = shell.wait_exit(PTY_BOUND).expect("the client must end");
    assert_eq!(status.code(), Some(0), "a detach ends with 0");
    let pauses = pauses_in(&event_log);
    assert!(pauses >= 1, "the stalled terminal pauses the client");

    let side = new_detached(&fixture, &["--name", "side", "--shell", "/bin/sh"]).await;
    assert_eq!(side.code, 0, "the side session starts: {}", side.stderr);
    stderr.push(side.stderr);

    // The first word of the command is a secret assignment.
    let sync_words = [
        format!("TOKEN={CONTENT_MARKER}-token"),
        "echo".to_string(),
        format!("{CONTENT_MARKER}-sync;"),
        "exit".to_string(),
        "3".to_string(),
    ];
    let sync_bytes = format!("bytes={}", sync_words.join(" ").len());
    let mut sync_args = vec!["terminal", "exec", &prefix, "--session", "logs", "--"];
    sync_args.extend(sync_words.iter().map(String::as_str));
    let sync = fixture.controller_run(0, &sync_args).await;
    assert_eq!(sync.code, 3, "the child code: {}", sync.stderr);
    assert!(
        sync.stdout_text()
            .contains(&format!("{CONTENT_MARKER}-sync")),
        "the output holds the marker"
    );
    stderr.push(sync.stderr);

    let queued = fixture
        .controller_run(
            0,
            &[
                "terminal",
                "exec",
                &prefix,
                "--session",
                "logs",
                "--async",
                "--",
                "echo",
                &format!("{CONTENT_MARKER}-async;"),
                "exit",
                "5",
            ],
        )
        .await;
    assert_eq!(queued.code, 0, "the child queues: {}", queued.stderr);
    let handle = queued.stdout_text().trim().to_string();
    let result = fixture
        .controller_run(0, &["terminal", "result", &prefix, &handle])
        .await;
    assert_eq!(result.code, 5, "the result code: {}", result.stderr);
    assert!(
        result
            .stdout_text()
            .contains(&format!("{CONTENT_MARKER}-async")),
        "the result holds the marker"
    );
    stderr.push(queued.stderr);
    stderr.push(result.stderr);

    let late = fixture
        .controller_run(
            0,
            &[
                "terminal",
                "exec",
                &prefix,
                "--session",
                "logs",
                "--async",
                "--",
                "sleep",
                "30;",
                "echo",
                &format!("{CONTENT_MARKER}-late"),
            ],
        )
        .await;
    assert_eq!(late.code, 0, "the second child queues: {}", late.stderr);
    stderr.push(late.stderr);

    // Ctrl-C closes the stream of a synchronous child before its exit.
    // The trap of the child ends it with 7 one second later.
    let mut command = Fixture::command(fixture.controllers[0].dir(), "C");
    command.args([
        "terminal",
        "exec",
        &prefix,
        "--session",
        "logs",
        "--",
        "trap",
        "'sleep 1; exit 7'",
        "TERM;",
        ":",
        &format!("{CONTENT_MARKER}-cut;"),
        "while",
        ":;",
        "do",
        "sleep",
        "0.2;",
        "done",
    ]);
    let cut = Guard::new(command.spawn().expect("the lptr binary must start"));
    // The start line of this child is the fourth one of the Controller.
    let started = sink.wait_lines("exec start", &[&peer], 4).await;
    assert_eq!(started.len(), 4, "the child starts: {}", sink.text());
    send_signal(cut.pid().expect("the command runs"), libc::SIGINT);
    let cut = wait_for_output(cut).await;
    assert_eq!(cut.code, 130, "Ctrl-C exits with 130: {}", cut.stderr);
    stderr.push(cut.stderr);
    let ended = sink
        .wait_lines("exec end", &[&peer, "status=code 7"], 1)
        .await;
    assert_eq!(
        ended.len(),
        1,
        "the child ends by its trap: {}",
        sink.text()
    );

    let list = list_json(&fixture).await;
    let sessions = list["sessions"]
        .as_array()
        .expect("the list holds sessions");
    let field_of = |name: &str, key: &str| -> String {
        sessions
            .iter()
            .find(|session| session["name"] == name)
            .and_then(|session| session[key].as_str())
            .map(str::to_string)
            .unwrap_or_else(|| panic!("the list must hold {key} of {name}: {list}"))
    };
    let logs_id = format!("session={}", field_of("logs", "id"));
    let side_id = format!("session={}", field_of("side", "id"));
    let logs_shell = format!(
        "shell={}",
        std::path::Path::new(&field_of("logs", "shell"))
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    );
    for name in ["logs", "side"] {
        let stop = fixture
            .controller_run(0, &["terminal", "stop", &prefix, name])
            .await;
        assert_eq!(stop.code, 0, "the stop of {name} passes: {}", stop.stderr);
        stderr.push(stop.stderr);
    }

    // Each count first reaches its number within the bound. A quiet time
    // then shows that no line comes twice.
    let counts: [(&str, Vec<&str>, usize); 10] = [
        ("terminal session start", vec![&logs_id, &logs_shell], 1),
        ("terminal session start", vec![&side_id, "shell=sh"], 1),
        ("terminal session end", vec![&logs_id, &logs_shell], 1),
        ("terminal session end", vec![&side_id, "shell=sh"], 1),
        (
            "terminal attach",
            vec![&logs_id, &peer, "kind=interactive"],
            1,
        ),
        ("terminal attach", vec![&logs_id, &peer, "kind=control"], 1),
        (
            "terminal detach",
            vec![&logs_id, &peer, "kind=interactive"],
            1,
        ),
        ("terminal detach", vec![&logs_id, &peer, "kind=control"], 1),
        (
            "terminal pause",
            vec![&logs_id, &peer, "kind=interactive"],
            pauses,
        ),
        ("exec start", vec![&peer, &sync_bytes], 1),
    ];
    let ends: [(&str, usize); 4] = [
        ("status=code 3", 1),
        ("status=code 5", 1),
        ("status=code 7", 1),
        ("status=signal 15", 1),
    ];
    for (message, fields, count) in &counts {
        sink.wait_lines(message, fields, *count).await;
    }
    for (status, count) in ends {
        sink.wait_lines("exec end", &[&peer, status], count).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    for (message, fields, count) in &counts {
        assert_eq!(
            sink.lines_of(message, fields).len(),
            *count,
            "{message} {fields:?}: {}",
            sink.text()
        );
    }
    for (status, count) in ends {
        assert_eq!(
            sink.lines_of("exec end", &[&peer, status]).len(),
            count,
            "exec end {status}"
        );
    }
    // No other line of the Controller comes. `-d` gives no attach, and
    // the result read and the stops give no line.
    for (message, total) in [
        ("terminal attach", 2),
        ("terminal detach", 2),
        ("terminal pause", pauses),
        ("exec start", 4),
        ("exec end", 4),
    ] {
        assert_eq!(
            sink.lines_of(message, &[&peer]).len(),
            total,
            "every {message} line of the Controller"
        );
    }

    // A start line holds three fields after its message, and no word of
    // the command.
    for line in sink.lines_of("exec start", &[&peer]) {
        let fields: Vec<&str> = line
            .split(": exec start ")
            .nth(1)
            .map(|tail| tail.split_whitespace().collect())
            .unwrap_or_default();
        assert!(
            matches!(
                fields.as_slice(),
                [peer_field, process, bytes]
                    if *peer_field == peer
                        && process.starts_with("process=")
                        && bytes.starts_with("bytes=")
            ),
            "the peer, the child, and the length alone: {line}"
        );
    }

    let log = sink.text();
    assert!(!log.is_empty(), "the capture holds the debug log");
    assert!(
        !log.contains(CONTENT_MARKER),
        "no log line holds content: {}",
        log.lines()
            .filter(|line| line.contains(CONTENT_MARKER))
            .collect::<Vec<_>>()
            .join("\n")
    );
    for text in &stderr {
        assert!(
            !text.contains(CONTENT_MARKER),
            "no error output holds content: {text}"
        );
    }
}
