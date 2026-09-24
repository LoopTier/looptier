//! Command-line tests of `lptr terminal new` and `lptr terminal list`.
//!
//! One Controller and one Target run inside the test process. The Target
//! starts its session holder from the `lptr` binary of this build. A guard
//! ends that holder at the end of each case.

mod common;

use std::os::unix::fs::PermissionsExt;

use std::time::{Duration, Instant};

use common::holders::{HolderGuard, holder_pids};
use common::pty::{PTY_BOUND, PtyClient};
use common::services::{Fixture, Output};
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
/// the list keeps one session. The names `a:b`, `a.b`, `-x`, and one of
/// 65 characters are usage errors, exit code 2. A missing directory, an
/// unreadable directory, and a missing shell give `cwd_missing`,
/// `cwd_unreadable`, and `shell_invalid`, exit code 1. No refusal leaves
/// a session or a registry entry.
///
/// Falsification: let `SessionTable::pick_name` accept a name in use. The
/// second start then passes, and its exit code assertion goes RED.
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
    assert!(sessions[0]["shell_pid"].as_u64().unwrap_or(0) > 0);

    let again = new_detached(&fixture, &["--name", "build"]).await;
    assert_eq!(again.code, 1, "a name in use fails: {}", again.stderr);
    assert!(
        again.stderr.contains(&cat.get("error-name-in-use")),
        "the refusal names the cause: {}",
        again.stderr
    );

    let long = "n".repeat(MAX_NAME_CHARS + 1);
    for name in ["a:b", "a.b", "-x", long.as_str()] {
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
    assert_eq!(
        fixture.target.daemon().processes().len(),
        0,
        "no refusal leaves a registry entry"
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
/// The test program runs in a pane: the alternate screen, cursor moves,
/// colors, and a DA1, a CPR, and a DA2 query. The screen of the client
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
/// detaches.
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
    // SAFETY: `kill` takes two numbers. The process is the child of this
    // test.
    unsafe {
        libc::kill(shell.pid(), libc::SIGTERM);
    }
    assert!(
        shell.wait_exit(PTY_BOUND).is_some(),
        "the client ends on SIGTERM"
    );
    assert_eq!(
        shell.modes(),
        PtyClient::modes_of_new_pty(),
        "the terminal is back in its mode after a signal"
    );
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
/// Two clients attach. The shell of one exits with code 4. Both clients
/// print the end line and exit with code 0. The list no longer shows the
/// session, and the process list shows no process.
///
/// Falsification: let the pane task close the queues of the clients
/// without `session_exit`. The relay then reports `holder_lost` at the
/// end of the holder connection, and the exit code assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shell_exit_ends_session() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let cat = english();
    let mut first = new_shell(&fixture, "ending", &[]);
    let mut second = attach(&fixture, "ending", &[], &[]);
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

/// Wait until the rows of a screen equal a list of texts.
///
/// Each row that the list does not name is empty. The cursor must stand
/// at `cursor` (column, row) and have the given visibility.
fn wait_view(client: &mut PtyClient, rows: &[(usize, String)], cursor: Option<(u16, u16)>) -> bool {
    let shown = client.wait_screen(PTY_BOUND, |state| {
        (0..state.rows).all(|row| {
            let expected = rows
                .iter()
                .find(|(at, _)| *at == row)
                .map_or("", |(_, text)| text.as_str());
            state.text(row) == expected
        }) && cursor.is_none_or(|(col, row)| state.cursor == (usize::from(col), usize::from(row)))
    });
    shown && client.cursor_visible() == cursor.is_some()
}

/// A client of another size shows the part of the pane that it can.
///
/// Client B attaches at 60 by 20 and again at 140 by 40. Client A then
/// attaches at 100 by 30. A is the most recent attach, and B sends no
/// resize, so A keeps the size. The pane draws text at the corners and
/// puts the cursor at column 90 and row 28, counted from 0. B at 60 by
/// 20 shows the columns 60 to 119 and the rows 9 to 28. The cursor
/// column is in the center, and the cursor is on the last row. Past the
/// pane edge the row is blank. With a hidden cursor, B at 60 by 20 shows
/// the top-left part. B at 140 by 40 shows the pane at the top left. The
/// cells outside the pane are blank, also where an earlier frame drew
/// text.
///
/// Falsification: in `view_offset` of `attach/render.rs`, return the
/// top-left part for a visible cursor too. The view of B at 60 by 20 then
/// stays at the top left, and its wait goes RED.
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

    owner.type_bytes(
        b"stty -echo; printf '\\033[2J\\033[1;1HTL\\033[30;100HZ\\033[29;87H%s\\033[29;100HE\\033[29;91H' M$((6*7))K; read x; printf '\\033[?25l'; read x; printf '\\033[?25h'; stty echo\r",
    );
    let marked = |left: usize| format!("{}M42K{}E", " ".repeat(left), " ".repeat(9));
    assert!(
        wait_view(
            &mut owner,
            &[
                (0, "TL".to_string()),
                (28, marked(86)),
                (29, format!("{}Z", " ".repeat(99)))
            ],
            Some((90, 28)),
        ),
        "the owner shows the whole pane: {}",
        owner.screen_text()
    );
    assert!(
        wait_view(&mut small, &[(19, marked(26))], Some((30, 19))),
        "the small client shows the part around the cursor: {}",
        small.screen_text()
    );
    let large_rows = [
        (0, "TL".to_string()),
        (28, marked(86)),
        (29, format!("{}Z", " ".repeat(99))),
    ];
    assert!(
        wait_view(&mut large, &large_rows, Some((90, 28))),
        "the large client shows the pane at the top left: {}",
        large.screen_text()
    );

    // The cursor goes out of sight.
    owner.type_bytes(b"\r");
    assert!(
        wait_view(&mut small, &[(0, "TL".to_string())], None),
        "the small client shows the top-left part: {}",
        small.screen_text()
    );
    assert!(
        wait_view(&mut large, &large_rows, None),
        "the large client keeps the pane at the top left: {}",
        large.screen_text()
    );

    owner.type_bytes(b"\r");
    for client in [&mut small, &mut large, &mut owner] {
        client.type_bytes(DETACH);
        assert_eq!(client.wait_exit(PTY_BOUND).and_then(|s| s.code()), Some(0));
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
