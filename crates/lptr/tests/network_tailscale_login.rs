#![allow(missing_docs)]
#![cfg(feature = "net-tailscale")]
//! CLI tests of the Tailscale login and logout against a headscale
//! fixture.
//!
//! Each test starts a Service with an embedded node, so the binary runs
//! in the node group of the test runner.

mod common;

use common::headscale::{
    HeadscaleFixture, LinkedNodes, auth_id_of, join_one, joined_address, node_expiry_secs,
};
use common::watch::WatchChild;
use common::{ServiceProcess, lptr_cmd};
use std::process::Output;
use std::time::{Duration, Instant};

/// The bound of one short CLI call.
const CALL: Duration = Duration::from_secs(30);

/// The bound of a CLI call that waits for a join or a login.
const LONG_CALL: Duration = Duration::from_secs(120);

/// Run one CLI call with `LC_ALL=C` and return its output.
fn run(dir: &std::path::Path, args: &[&str]) -> Output {
    lptr_cmd(dir)
        .env("LC_ALL", "C")
        .args(args)
        .timeout(CALL)
        .output()
        .expect("the command must run")
}

/// Run one CLI call with a line on stdin.
fn run_with_stdin(dir: &std::path::Path, args: &[&str], stdin: &str) -> Output {
    lptr_cmd(dir)
        .env("LC_ALL", "C")
        .args(args)
        .write_stdin(format!("{stdin}\n"))
        .timeout(LONG_CALL)
        .output()
        .expect("the command must run")
}

/// The text of one stream of an output.
fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Read `network show <name> --json`.
fn show_json(dir: &std::path::Path, name: &str) -> serde_json::Value {
    let out = run(dir, &["network", "show", name, "--json"]);
    assert!(
        out.status.success(),
        "show must succeed: {}",
        text(&out.stderr)
    );
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("show must print JSON: {e}: {}", text(&out.stdout)))
}

/// Poll `network show <name> --json` until `done` holds, for `bound`.
///
/// The answer is the last document.
fn poll_show(
    dir: &std::path::Path,
    name: &str,
    bound: Duration,
    done: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    let deadline = Instant::now() + bound;
    loop {
        let show = show_json(dir, name);
        if done(&show) || Instant::now() >= deadline {
            return show;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The state word of a show document.
fn state_of(show: &serde_json::Value) -> &str {
    show["state"].as_str().unwrap_or("")
}

/// Add a keyless Tailscale profile `name` against `url` and return
/// the output of the add.
fn add_keyless(dir: &std::path::Path, name: &str, url: &str, host: &str) -> Output {
    lptr_cmd(dir)
        .env("LC_ALL", "C")
        .args([
            "network",
            "add",
            "tailscale",
            "--name",
            name,
            "--control-server",
            url,
            "--hostname",
            host,
        ])
        .timeout(LONG_CALL)
        .output()
        .expect("the add must run")
}

/// The login URL in the output of a keyless add.
fn url_of_add(out: &Output) -> String {
    let stdout = text(&out.stdout);
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("Log in at: "))
        .unwrap_or_else(|| panic!("the add must print the login URL: {stdout}"))
        .trim()
        .to_string()
}

/// Start `network login <name>` as a child with `LC_ALL=C`.
fn login_child(dir: &std::path::Path, name: &str) -> WatchChild {
    WatchChild::spawn(dir, &["network", "login", name], "C")
}

/// The URL of the first line of a login child, inside 25 s.
fn first_url(login: &mut WatchChild) -> String {
    let (_, first) = login
        .try_next(Duration::from_secs(25))
        .expect("the login must print its first line within 25 s");
    first
        .strip_prefix("Log in at: ")
        .unwrap_or_else(|| panic!("the first line must name the URL: {first}"))
        .trim()
        .to_string()
}

/// Read every line of a child until it ends, inside `bound`.
fn lines_until_end(child: &mut WatchChild, bound: Duration) -> Vec<String> {
    let deadline = Instant::now() + bound;
    let mut lines = Vec::new();
    while let Some((_, line)) = child.try_next(deadline.saturating_duration_since(Instant::now())) {
        lines.push(line);
    }
    lines
}

/// Count the hits of `needle` in every file below `dir`, as raw bytes.
fn hits_in_dir(dir: &std::path::Path, needle: &[u8]) -> usize {
    let mut hits = 0;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            hits += hits_in_dir(&path, needle);
        } else if let Ok(bytes) = std::fs::read(&path) {
            hits += bytes.windows(needle.len()).filter(|w| *w == needle).count();
        }
    }
    hits
}

/// Seconds since the epoch, now.
fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock runs after the epoch")
        .as_secs() as i64
}

/// Whether the node object of the fixture holds an expiry in the past.
fn expired(node: &serde_json::Value) -> bool {
    node_expiry_secs(node).is_some_and(|secs| secs > 0 && secs <= now_secs())
}

/// Join one Service to the fixture with a key, as profile `t`.
fn join_with_key(dir: &std::path::Path, hs: &HeadscaleFixture, host: &str) -> String {
    join_one(dir, "t", host, &hs.url, &hs.key1);
    joined_address(dir, "t", Duration::from_secs(60))
}

/// The tracer case: a keyless add, a login that `auth register`
/// completes, and the readback of `show`.
///
/// The login prints `Log in at: <url>` as its first line within 25 s.
/// The register of that URL ends the child with exit 0 within 30 s. The
/// child prints the joined state and a `100.64.` address. `show` then
/// reads `joined` with an address and no login URL. The help of
/// `--timeout` names the default 0 and no bound.
///
/// Falsification: drop the URL update of `serve_network_login` in the
/// router of the Service. The first line never comes, and the case
/// goes RED.
#[test]
fn lan_login_prints_the_url_and_ends_joined() {
    let hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());
    let added = add_keyless(tmp.path(), "t", &hs.url, "node-a");
    assert!(
        added.status.success(),
        "the keyless add must succeed: {}",
        text(&added.stderr)
    );

    let mut login = login_child(tmp.path(), "t");
    let url = first_url(&mut login);
    assert!(url.starts_with(&hs.url), "the URL names the fixture: {url}");
    eprintln!("the login URL of the fixture: {url}");
    let registered = Instant::now();
    hs.register_auth_url(&url);
    let status = login.wait(Duration::from_secs(30));
    let rest = lines_until_end(&mut login, Duration::from_secs(2));
    assert!(
        registered.elapsed() <= Duration::from_secs(30),
        "the login ends within 30 s of the register"
    );
    assert_eq!(status.code(), Some(0), "the login ends with 0: {rest:?}");
    let done = rest
        .iter()
        .chain(login.seen.iter())
        .find(|line| line.starts_with("joined \"t\""))
        .unwrap_or_else(|| panic!("the login prints the done line: {rest:?} {:?}", login.seen))
        .clone();
    assert!(
        done.contains("100.64."),
        "the done line names the address: {done}"
    );

    let show = show_json(tmp.path(), "t");
    assert_eq!(state_of(&show), "joined", "show reads joined: {show}");
    let ips = show["ips"].as_array().cloned().unwrap_or_default();
    assert!(
        ips.iter()
            .any(|ip| ip.as_str().is_some_and(|ip| ip.starts_with("100.64."))),
        "show carries the address: {show}"
    );
    assert!(
        show.get("auth_url").is_none(),
        "no login URL after the login: {show}"
    );

    let help = run(tmp.path(), &["network", "login", "--help"]);
    let help = text(&help.stdout);
    assert!(
        help.contains("The default is 0: no bound."),
        "the help of --timeout names the default: {help}"
    );
}

/// The fixture completes a login URL, reads a node back, and expires
/// it.
///
/// The case pins the two facts of the fixture. The auth ID is the last
/// path segment of the URL. The node object names its expiry in the
/// field of `NODE_EXPIRY_FIELD`.
///
/// Falsification: return the first path segment from `auth_id_of`. The
/// register fails, and the case goes RED.
#[test]
fn lan_the_fixture_registers_expires_and_reads_a_node() {
    let hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());
    let added = add_keyless(tmp.path(), "t", &hs.url, "node-f");
    assert!(added.status.success(), "the add: {}", text(&added.stderr));
    let url = url_of_add(&added);
    assert!(
        auth_id_of(&url).is_some(),
        "the URL carries an auth ID: {url}"
    );
    assert!(
        hs.node_json("node-f").is_none(),
        "no node before the register"
    );

    hs.register_auth_url(&url);
    let show = poll_show(tmp.path(), "t", Duration::from_secs(30), |show| {
        state_of(show) == "joined"
    });
    assert_eq!(
        state_of(&show),
        "joined",
        "the register joins the node: {show}"
    );
    let node = hs
        .node_json("node-f")
        .expect("the node appears after the register");
    eprintln!("the node object before the expiry: {node}");
    let now = now_secs();
    let before = node_expiry_secs(&node);
    assert!(
        before.is_none_or(|secs| secs <= 0 || secs > now),
        "the new node holds no past expiry: {node}"
    );

    hs.expire_node("node-f");
    // The clock is read after the expiry call. One admin call of the
    // fixture can take seconds on a loaded host.
    let now = now_secs();
    let expired = hs
        .node_json("node-f")
        .expect("the node stays after the expiry");
    eprintln!("the node object after the expiry: {expired}");
    let after = node_expiry_secs(&expired).expect("the expired node carries an expiry");
    assert!(
        after > 0 && after <= now,
        "the expiry lies in the past: {expired}"
    );
    let state = poll_show(tmp.path(), "t", Duration::from_secs(30), |show| {
        state_of(show) == "needs-auth"
    });
    assert_eq!(
        state_of(&state),
        "needs-auth",
        "the expired node needs a login: {state}"
    );
}

/// A keyless add starts the node, records `needs-auth`, and prints the
/// login URL and the hint of `network login`.
///
/// The add exits 0. Its output names `needs-auth`, a URL of the
/// fixture, and the hint. `show` reads `needs-auth` with the URL and no
/// address. `networks.json` holds the control server and the hostname,
/// and no key.
///
/// Falsification: answer `joining` with no URL from the keyless arm of
/// `handle_network_add`. The add prints no URL, and the case goes RED.
#[test]
fn lan_add_without_a_key_reads_needs_auth_with_the_url() {
    let hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());
    let added = add_keyless(tmp.path(), "t", &hs.url, "node-k");
    let stdout = text(&added.stdout);
    assert_eq!(
        added.status.code(),
        Some(0),
        "the add exits 0: {}",
        text(&added.stderr)
    );
    assert!(
        stdout.contains("(needs-auth)"),
        "the add names needs-auth: {stdout}"
    );
    let url = url_of_add(&added);
    assert!(url.starts_with(&hs.url), "the URL names the fixture: {url}");
    assert!(
        stdout.contains("Run `lptr network login t` to log in."),
        "the add prints the hint: {stdout}"
    );

    let show = poll_show(tmp.path(), "t", Duration::from_secs(10), |show| {
        state_of(show) == "needs-auth" && show.get("auth_url").is_some()
    });
    assert_eq!(state_of(&show), "needs-auth", "{show}");
    assert_eq!(show["auth_url"].as_str(), Some(url.as_str()), "{show}");
    assert_eq!(show["ips"], serde_json::json!([]), "no address: {show}");

    let file = std::fs::read_to_string(tmp.path().join("networks.json")).expect("the registry");
    let registry: serde_json::Value = serde_json::from_str(&file).expect("JSON");
    let params = &registry["profiles"][0]["params"];
    assert_eq!(
        params["control_server"].as_str(),
        Some(hs.url.as_str()),
        "{file}"
    );
    assert_eq!(params["hostname"].as_str(), Some("node-k"), "{file}");
    for word in ["secret", "auth_key", "tskey-", "hskey-"] {
        assert!(
            !file.contains(word),
            "the registry holds no key ({word}): {file}"
        );
    }
}

/// The `--timeout` bound ends the wait with exit 1. The login stays in
/// flight: `show` keeps `needs-auth` and the same URL.
///
/// Falsification: drop the bound of `cmd_network_login` in the CLI. The
/// command waits on, and the duration assertion goes RED.
#[test]
fn lan_login_timeout_leaves_the_login_in_flight() {
    let hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());
    let added = add_keyless(tmp.path(), "t", &hs.url, "node-t");
    assert!(added.status.success(), "the add: {}", text(&added.stderr));
    let url = url_of_add(&added);

    let since = Instant::now();
    let out = run(tmp.path(), &["network", "login", "t", "--timeout", "2"]);
    let took = since.elapsed();
    let stderr = text(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "the bound gives exit 1: {stderr}"
    );
    assert!(
        took >= Duration::from_millis(1900) && took < Duration::from_secs(10),
        "the command ends at the bound: {took:?}"
    );
    assert!(
        stderr.contains("the login did not end within 2 seconds"),
        "the timeout line: {stderr}"
    );
    let show = show_json(tmp.path(), "t");
    assert_eq!(
        state_of(&show),
        "needs-auth",
        "the login stays in flight: {show}"
    );
    assert_eq!(
        show["auth_url"].as_str(),
        Some(url.as_str()),
        "the same URL: {show}"
    );
}

/// Ctrl+C ends the login with exit 130. The login stays in flight: a
/// later register of the URL joins the node without a second login.
///
/// Falsification: drop the Ctrl-C branch of `cmd_network_login`. The
/// signal ends the process with no code, and the code assertion goes
/// RED.
#[test]
fn lan_login_ctrl_c_leaves_the_login_in_flight() {
    let hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());
    let added = add_keyless(tmp.path(), "t", &hs.url, "node-c");
    assert!(added.status.success(), "the add: {}", text(&added.stderr));

    let mut login = login_child(tmp.path(), "t");
    let url = first_url(&mut login);
    // SAFETY: kill(2) sends SIGINT to a child process of this test.
    let sent = unsafe { libc::kill(login.pid(), libc::SIGINT) };
    assert_eq!(sent, 0, "the signal must reach the child");
    let status = login.wait(Duration::from_secs(10));
    assert_eq!(status.code(), Some(130), "Ctrl+C gives 130");
    let show = show_json(tmp.path(), "t");
    assert_eq!(
        state_of(&show),
        "needs-auth",
        "the login stays in flight: {show}"
    );

    hs.register_auth_url(&url);
    let show = poll_show(tmp.path(), "t", Duration::from_secs(30), |show| {
        state_of(show) == "joined"
    });
    assert_eq!(
        state_of(&show),
        "joined",
        "the register joins the node: {show}"
    );
}

/// `show` prints the login URL while the node needs a login, with the
/// Tailscale fields.
///
/// The text form carries `Login URL: <url>` and `Control:
/// disconnected`. The JSON form carries the URL, the map poll flag
/// false, the enabled flag, the hostname, and the control server. The
/// URL equals the URL of the add.
///
/// Falsification: drop the login URL line of `tailscale_show_lines` in
/// the CLI. The text assertion goes RED.
#[test]
fn lan_show_prints_the_auth_url_while_needs_auth() {
    let hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());
    let added = add_keyless(tmp.path(), "t", &hs.url, "node-s");
    assert!(added.status.success(), "the add: {}", text(&added.stderr));
    let url = url_of_add(&added);

    let shown = run(tmp.path(), &["network", "show", "t"]);
    let stdout = text(&shown.stdout);
    assert!(
        stdout
            .lines()
            .any(|line| line == format!("Login URL: {url}")),
        "the text form names the URL: {stdout}"
    );
    assert!(
        stdout.lines().any(|line| line == "Control: disconnected"),
        "the text form names the control line: {stdout}"
    );
    let show = show_json(tmp.path(), "t");
    assert_eq!(show["auth_url"].as_str(), Some(url.as_str()), "{show}");
    assert_eq!(
        show["control_connected"],
        serde_json::json!(false),
        "{show}"
    );
    assert_eq!(show["enabled"], serde_json::json!(true), "{show}");
    assert_eq!(show["hostname"].as_str(), Some("node-s"), "{show}");
    assert_eq!(
        show["control_server"].as_str(),
        Some(hs.url.as_str()),
        "{show}"
    );
}

/// A key login on a fresh node joins without a browser.
///
/// The command exits 0 with the joined line and no URL line. `show`
/// reads `joined`. The key appears in no file of the data folder. It
/// appears in no output of the command and of the Service.
///
/// Falsification: call the browser login on the key form in
/// `start_login` of the Service. The node never joins, and the exit
/// assertion goes RED.
#[test]
fn lan_login_with_a_key_on_a_fresh_node() {
    let hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let svc = ServiceProcess::start(tmp.path());
    let added = add_keyless(tmp.path(), "t", &hs.url, "node-f");
    assert!(added.status.success(), "the add: {}", text(&added.stderr));

    let key = hs.new_key();
    let out = run_with_stdin(
        tmp.path(),
        &["network", "login", "t", "--auth-key-stdin"],
        &key,
    );
    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "the key login exits 0: {stderr}"
    );
    assert!(stdout.contains("joined \"t\""), "the done line: {stdout}");
    assert!(!stdout.contains("Log in at:"), "no URL line: {stdout}");
    let show = poll_show(tmp.path(), "t", Duration::from_secs(30), |show| {
        state_of(show) == "joined"
    });
    assert_eq!(state_of(&show), "joined", "{show}");

    assert_eq!(
        hits_in_dir(tmp.path(), key.as_bytes()),
        0,
        "no file holds the key"
    );
    assert!(
        !stdout.contains(&key) && !stderr.contains(&key),
        "no output holds the key"
    );
    let service_text = svc
        .captured_stdout()
        .into_iter()
        .chain(svc.captured_stderr())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !service_text.contains(&key),
        "the Service output holds no key"
    );
}

/// A key that the control server refuses ends the login with the
/// reason of the server. The node then reads `error` with that text.
///
/// The key never shows: the outputs carry no copy of it.
///
/// Falsification: return the key form to the wait with no error check
/// in `serve_network_login`. The command waits on, and the exit
/// assertion goes RED.
#[test]
fn lan_login_with_an_invalid_key_names_the_reason() {
    let hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let svc = ServiceProcess::start(tmp.path());
    let added = add_keyless(tmp.path(), "t", &hs.url, "node-i");
    assert!(added.status.success(), "the add: {}", text(&added.stderr));

    let key = "hskey-auth-invalid";
    let out = run_with_stdin(
        tmp.path(),
        &["network", "login", "t", "--auth-key-stdin"],
        key,
    );
    let stderr = text(&out.stderr);
    let stdout = text(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(1),
        "the refused key gives exit 1: {stderr}"
    );
    assert!(
        stderr.contains("login failed:"),
        "the login-failed line: {stderr}"
    );
    assert!(
        stderr.contains("The last login error was:"),
        "the detail carries the login error of the node: {stderr}"
    );
    let show = show_json(tmp.path(), "t");
    let state = state_of(&show);
    assert!(state.starts_with("error"), "the node reads error: {show}");
    assert!(
        state.contains("The last login error was:"),
        "the state carries the reason: {show}"
    );
    assert!(
        !stdout.contains(key) && !stderr.contains(key),
        "no output holds the key"
    );
    let service_text = svc
        .captured_stdout()
        .into_iter()
        .chain(svc.captured_stderr())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !service_text.contains(key),
        "the Service output holds no key"
    );
}

/// `logout` closes the Sessions over the node, expires the key on the
/// control server, and leaves the node in `needs-auth`.
///
/// The Target logs out while the Controller runs one exec over the
/// tailnet. The command prints `sessions closed: 1` and `needs-auth`.
/// The exec ends with the lost-Session line and exit 1. `show` reads
/// `needs-auth` with no address and `enabled: true`. The node row of
/// the fixture shows an expiry in the past.
///
/// Falsification: skip the logout call of `handle_network_logout`. The
/// node row keeps no expiry, and the expiry assertion goes RED.
#[test]
fn lan_logout_expires_the_key_and_ends_the_sessions() {
    let linked = LinkedNodes::start();
    let mut exec = linked.start_exec(30);
    let (_, line) = exec.next(Duration::from_secs(60));
    assert_eq!(line.trim(), "started", "the exec runs over the tailnet");

    let since = Instant::now();
    let out = run(linked.target(), &["network", "logout", "t"]);
    let stdout = text(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "the logout: {}",
        text(&out.stderr)
    );
    assert!(
        stdout.contains("sessions closed: 1"),
        "one Session closed: {stdout}"
    );
    assert!(stdout.contains("(needs-auth)"), "the state word: {stdout}");
    let status = exec.wait(Duration::from_secs(20));
    eprintln!("the exec ended {:?} after the logout", since.elapsed());
    assert_eq!(
        status.code(),
        Some(1),
        "the exec exits 1 on the lost Session"
    );
    assert!(
        exec.stderr_text()
            .contains("the connection to the target point ended"),
        "the lost-Session line: {}",
        exec.stderr_text()
    );
    let show = show_json(linked.target(), "t");
    assert_eq!(state_of(&show), "needs-auth", "{show}");
    assert_eq!(show["ips"], serde_json::json!([]), "no address: {show}");
    assert_eq!(show["enabled"], serde_json::json!(true), "{show}");
    let node = linked
        .fixture
        .node_json("node-b")
        .expect("the node stays listed");
    assert!(expired(&node), "the node key expired: {node}");
}

/// `logout` of a stopped node expires the key too, and the node reads
/// `needs-auth`.
///
/// Falsification: refuse a stopped profile in `handle_network_logout`.
/// The exit assertion goes RED.
#[test]
fn lan_logout_of_a_stopped_node_expires_the_key() {
    let hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());
    join_with_key(tmp.path(), &hs, "node-d");
    let down = run(tmp.path(), &["network", "down", "t"]);
    assert!(down.status.success(), "the down: {}", text(&down.stderr));

    let out = run(tmp.path(), &["network", "logout", "t"]);
    let stdout = text(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "the logout: {}",
        text(&out.stderr)
    );
    assert!(stdout.contains("(needs-auth)"), "the state word: {stdout}");
    let show = show_json(tmp.path(), "t");
    assert_eq!(state_of(&show), "needs-auth", "{show}");
    let node = hs.node_json("node-d").expect("the node stays listed");
    assert!(expired(&node), "the node key expired: {node}");
}

/// A login with the control server unreachable fails with the cause.
///
/// The planted profile names port 1 of the loopback, where no program
/// listens. Linux and macOS refuse a connect to it at once. A guard
/// connect checks that fact of the host before the Service starts. The
/// rejoin of the Service fails first. The login then starts the node, and it ends
/// with exit 1 within 30 s. The line names the control endpoint and the
/// dial failure. `show` reads `error` with the cause and no URL.
///
/// Falsification: drop the failure arm of `wait_for_login_url`. The
/// login waits to the deadline with no cause, and the endpoint
/// assertion goes RED.
#[test]
fn lan_login_with_an_unreachable_control_fails_with_the_cause() {
    let port: u16 = 1;
    let refused: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
    match std::net::TcpStream::connect_timeout(&refused, Duration::from_secs(2)) {
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {}
        other => panic!(
            "the host must refuse a connect to {refused} at once, \
             but the guard connect gave: {other:?}"
        ),
    }
    let control = format!("http://127.0.0.1:{port}");
    let tmp = tempfile::TempDir::new().unwrap();
    let registry = serde_json::json!({
        "v": 1,
        "profiles": [{
            "id": "tailscale-closed",
            "type": "tailscale",
            "display_name": "t",
            "origin": "configured",
            "params": { "control_server": control, "hostname": "node-u" },
            "added_utc": 1000
        }]
    });
    std::fs::write(
        tmp.path().join("networks.json"),
        serde_json::to_string_pretty(&registry).unwrap(),
    )
    .unwrap();
    std::fs::create_dir_all(tmp.path().join("net").join("tailscale-closed")).unwrap();
    let _svc = ServiceProcess::start(tmp.path());
    // The rejoin of the Service fails at its deadline first.
    let show = poll_show(tmp.path(), "t", Duration::from_secs(60), |show| {
        state_of(show).starts_with("error")
    });
    assert!(
        state_of(&show).starts_with("error"),
        "the rejoin fails: {show}"
    );

    let since = Instant::now();
    let out = run(tmp.path(), &["network", "login", "t"]);
    let took = since.elapsed();
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "the login fails: {stderr}");
    assert!(
        took < Duration::from_secs(30),
        "the login ends within 30 s: {took:?}"
    );
    assert!(
        stderr.contains("login failed:"),
        "the login-failed line: {stderr}"
    );
    assert!(
        stderr.contains(&format!("127.0.0.1:{port}")),
        "the line names the control endpoint: {stderr}"
    );
    assert!(
        stderr.contains("connection refused"),
        "the line names the dial failure: {stderr}"
    );
    let show = show_json(tmp.path(), "t");
    assert!(
        state_of(&show).starts_with("error"),
        "show reads error: {show}"
    );
    assert!(
        state_of(&show).contains("connection refused"),
        "show carries the cause: {show}"
    );
    assert!(show.get("auth_url").is_none(), "no login URL: {show}");
}

/// After a logout the browser login gets a new URL and joins again. The
/// fixture keeps one node with the same name and a valid key.
///
/// The profile is added keyless, so the add prints a URL. A login, a
/// register, a logout, and a second login follow. The second URL
/// differs from the URL of the add.
///
/// Falsification: send no prefs with the login of `login` in the Go
/// overlay. The node asks the default control server, no URL of the
/// fixture comes, and the case goes RED.
#[test]
fn lan_login_after_logout_gets_a_new_url() {
    let hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());
    let added = add_keyless(tmp.path(), "t", &hs.url, "node-l");
    assert!(added.status.success(), "the add: {}", text(&added.stderr));
    let add_url = url_of_add(&added);

    let mut login = login_child(tmp.path(), "t");
    let url = first_url(&mut login);
    hs.register_auth_url(&url);
    let status = login.wait(Duration::from_secs(30));
    assert_eq!(status.code(), Some(0), "the first login: {:?}", login.seen);
    let first = hs.node_json("node-l").expect("the node is listed");
    let out = run(tmp.path(), &["network", "logout", "t"]);
    assert!(out.status.success(), "the logout: {}", text(&out.stderr));

    let mut login = login_child(tmp.path(), "t");
    let url = first_url(&mut login);
    assert!(
        url.starts_with(&hs.url),
        "the new URL names the fixture: {url}"
    );
    assert_ne!(url, add_url, "the URL differs from the one of the add");
    hs.register_auth_url(&url);
    let status = login.wait(Duration::from_secs(30));
    assert_eq!(
        status.code(),
        Some(0),
        "the login ends joined: {:?}",
        login.seen
    );
    let show = show_json(tmp.path(), "t");
    assert_eq!(state_of(&show), "joined", "{show}");
    let nodes: Vec<_> = hs
        .nodes()
        .into_iter()
        .filter(|node| node["given_name"] == "node-l")
        .collect();
    assert_eq!(nodes.len(), 1, "one node with the name: {nodes:?}");
    assert_eq!(
        nodes[0]["id"], first["id"],
        "the same machine entry: {nodes:?}"
    );
    assert!(!expired(&nodes[0]), "a valid key again: {nodes:?}");
}

/// After a logout the key login joins with no browser. The fixture
/// keeps the same node.
///
/// Falsification: skip the start with the key in `login` of the Go
/// overlay. The node waits for a browser, and the exit assertion goes
/// RED.
#[test]
fn lan_key_login_after_logout_needs_no_browser() {
    let hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());
    join_with_key(tmp.path(), &hs, "node-r");
    let first = hs.node_json("node-r").expect("the node is listed");
    let out = run(tmp.path(), &["network", "logout", "t"]);
    assert!(out.status.success(), "the logout: {}", text(&out.stderr));

    let key = hs.new_key();
    let out = run_with_stdin(
        tmp.path(),
        &["network", "login", "t", "--auth-key-stdin"],
        &key,
    );
    let stdout = text(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "the key login: {}",
        text(&out.stderr)
    );
    assert!(!stdout.contains("Log in at:"), "no URL line: {stdout}");
    assert!(stdout.contains("joined \"t\""), "the done line: {stdout}");
    let node = hs.node_json("node-r").expect("the node is listed");
    assert_eq!(node["id"], first["id"], "the same node: {node}");
    assert!(!expired(&node), "a valid key again: {node}");
}

/// `login` on a joined node changes nothing.
///
/// The command exits 0 within 5 s with the already-joined line. `show`
/// reads `joined` with the same address. The exec over the tailnet
/// still runs. The peers watch of the Controller prints no added or
/// removed row and no state line. A re-auth is `logout` then `login`:
/// those two commands print a new login URL.
///
/// Falsification: drop the joined check of `start_login` in the
/// Service. The browser login stops the node, and the exec assertion
/// goes RED.
#[test]
fn lan_login_on_a_joined_node_is_a_no_op() {
    let linked = LinkedNodes::start();
    let mut watch = WatchChild::spawn(
        linked.controller(),
        &["network", "peers", "t", "--watch", "--json"],
        "C",
    );
    let (_, snapshot) = watch.next(Duration::from_secs(20));
    assert!(snapshot.contains("snapshot"), "{snapshot}");
    let mut exec = linked.start_exec(30);
    let (_, line) = exec.next(Duration::from_secs(60));
    assert_eq!(line.trim(), "started", "the exec runs over the tailnet");

    let since = Instant::now();
    let out = run(linked.target(), &["network", "login", "t"]);
    let stdout = text(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "the no-op: {}",
        text(&out.stderr)
    );
    assert!(
        since.elapsed() < Duration::from_secs(5),
        "the no-op ends within 5 s"
    );
    assert!(
        stdout.contains("the network \"t\" is joined; nothing changed."),
        "the already-joined line: {stdout}"
    );
    let show = show_json(linked.target(), "t");
    assert_eq!(state_of(&show), "joined", "{show}");
    assert!(
        show["ips"]
            .as_array()
            .is_some_and(|ips| ips.iter().any(|ip| ip == linked.target_address.as_str())),
        "the same address: {show}"
    );
    std::thread::sleep(Duration::from_secs(3));
    assert!(exec.running(), "the exec still runs");
    while let Some((_, line)) = watch.try_next(Duration::from_millis(500)) {
        assert!(
            !line.contains("\"removed\"") && !line.contains("\"added\""),
            "the watch prints no row change: {line}"
        );
        assert!(
            !line.contains("\"state\""),
            "the watch prints no state line: {line}"
        );
    }

    let out = run(linked.target(), &["network", "logout", "t"]);
    assert!(out.status.success(), "the logout: {}", text(&out.stderr));
    let mut login = login_child(linked.target(), "t");
    let url = first_url(&mut login);
    assert!(
        url.starts_with(&linked.fixture.url),
        "a new login URL: {url}"
    );
}

/// Plant one stopped Tailscale profile `t`. Its control server is a
/// closed loopback port, so no case reaches a control server.
fn plant_stopped_profile(dir: &std::path::Path) {
    let id = "tailscale-0011223344556688";
    let registry = serde_json::json!({
        "v": 1,
        "profiles": [{
            "id": id,
            "type": "tailscale",
            "display_name": "t",
            "origin": "configured",
            "enabled": false,
            "params": { "control_server": "http://127.0.0.1:9", "hostname": "node-p" },
            "added_utc": 1000
        }]
    });
    std::fs::write(
        dir.join("networks.json"),
        serde_json::to_string_pretty(&registry).unwrap(),
    )
    .unwrap();
    std::fs::create_dir_all(dir.join("net").join(id)).unwrap();
}

/// `set --control-server` is refused before any IPC call.
///
/// The command exits 2 with the hint that names `network logout` then
/// `network login`, or `network remove` then `network add`. No Service
/// runs, so the refusal comes before any IPC call. The profile file
/// stays as it was.
///
/// Falsification: drop the refusal of `--control-server` in the `Set`
/// arm of the CLI. The command reaches for the Service, and the exit
/// assertion goes RED.
#[test]
fn set_control_server_is_refused_with_the_hint() {
    let tmp = tempfile::TempDir::new().unwrap();
    plant_stopped_profile(tmp.path());
    let before = std::fs::read_to_string(tmp.path().join("networks.json")).unwrap();
    let out = run(
        tmp.path(),
        &[
            "network",
            "set",
            "t",
            "--control-server",
            "http://example.invalid",
        ],
    );
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "a usage error: {stderr}");
    assert!(
        stderr.contains(
            "Run `lptr network logout` and then `lptr network login`, \
             or run `lptr network remove` and then `lptr network add`."
        ),
        "the hint: {stderr}"
    );
    let after = std::fs::read_to_string(tmp.path().join("networks.json")).unwrap();
    assert_eq!(before, after, "the profile is unchanged");
}

/// `login` of a stopped profile is refused with `network_stopped`.
///
/// The line names `network up`, as `reconnect` does.
///
/// Falsification: drop the enabled check of `start_login` in the
/// Service. The node starts, and the exit assertion goes RED.
#[test]
fn lan_login_of_a_stopped_profile_is_refused() {
    let tmp = tempfile::TempDir::new().unwrap();
    plant_stopped_profile(tmp.path());
    let _svc = ServiceProcess::start(tmp.path());
    let out = run(tmp.path(), &["network", "login", "t"]);
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "the refusal: {stderr}");
    assert!(
        stderr.contains("the network \"t\" is stopped. Run `lptr network up t` to start it."),
        "the line names network up: {stderr}"
    );
}

/// `login` after `down` is refused with `network_stopped`.
///
/// The node of the profile stays in the Service, turned off. The
/// command exits 1, and the line names `network up`. `show` still reads
/// `stopped`.
///
/// Falsification: drop the enabled check of `start_login` in the
/// Service. The login reaches the kept node, and the line assertion
/// goes RED.
#[test]
fn lan_login_on_a_stopped_profile_is_refused() {
    let hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());
    join_with_key(tmp.path(), &hs, "node-q");
    let down = run(tmp.path(), &["network", "down", "t"]);
    assert!(down.status.success(), "the down: {}", text(&down.stderr));

    let since = Instant::now();
    let out = run(tmp.path(), &["network", "login", "t"]);
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "the refusal: {stderr}");
    assert!(
        since.elapsed() < Duration::from_secs(5),
        "the refusal comes at once"
    );
    assert!(
        stderr.contains("the network \"t\" is stopped. Run `lptr network up t` to start it."),
        "the line names network up: {stderr}"
    );
    assert!(
        !text(&out.stdout).contains("Log in at:"),
        "no login URL: {}",
        text(&out.stdout)
    );
    let show = show_json(tmp.path(), "t");
    assert_eq!(state_of(&show), "stopped", "{show}");
}

/// A failed logout leaves a node that recovers with its control server.
///
/// The node joins through the browser login. The fixture stops, and
/// `logout` fails with `logout_failed`. The fixture starts again on the
/// same port and state. Within 10 s the node reads `joined` with the map
/// poll on. A second `logout` then works, and the node key expires.
///
/// The logout attempt clears the node key of the control client. The
/// restore of the prefs builds a new client, which takes the stored key
/// again.
///
/// Falsification: drop the start that follows the restore edit in
/// `TsnetEditPrefs`. The node stays cut off, and the joined assertion
/// goes RED.
#[test]
fn lan_a_failed_logout_recovers_with_the_control_server() {
    let mut hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());
    let added = add_keyless(tmp.path(), "t", &hs.url, "node-o");
    assert!(added.status.success(), "the add: {}", text(&added.stderr));
    hs.register_auth_url(&url_of_add(&added));
    let show = poll_show(tmp.path(), "t", Duration::from_secs(30), |show| {
        state_of(show) == "joined" && show["control_connected"] == true
    });
    assert_eq!(state_of(&show), "joined", "the browser login: {show}");

    hs.stop();
    let show = poll_show(tmp.path(), "t", Duration::from_secs(30), |show| {
        show["control_connected"] == false
    });
    assert_eq!(
        show["control_connected"],
        serde_json::json!(false),
        "{show}"
    );
    let out = run(tmp.path(), &["network", "logout", "t"]);
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "the logout fails: {stderr}");
    assert!(stderr.contains("logout failed:"), "{stderr}");

    hs.restart();
    let since = Instant::now();
    let show = poll_show(tmp.path(), "t", Duration::from_secs(10), |show| {
        state_of(show) == "joined" && show["control_connected"] == true
    });
    eprintln!("the node {:?} after the restart: {show}", since.elapsed());
    assert_eq!(state_of(&show), "joined", "the node recovers: {show}");
    assert_eq!(
        show["control_connected"],
        serde_json::json!(true),
        "the map poll comes back within 10 s: {show}"
    );

    let out = run(tmp.path(), &["network", "logout", "t"]);
    let stdout = text(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "the second logout: {}",
        text(&out.stderr)
    );
    assert!(stdout.contains("(needs-auth)"), "the state word: {stdout}");
    let node = hs.node_json("node-o").expect("the node stays listed");
    assert!(expired(&node), "the node key expired: {node}");
}

/// A good key after a refused key joins the node.
///
/// The refused key leaves its error text on the node. The good key then
/// exits 0 with the joined line, and `show` reads `joined`.
///
/// Falsification: take the state word of the peer report in the wait of
/// `serve_network_login`, not the live state. The report carries the
/// old error, the command exits 1, and the exit assertion goes RED.
#[test]
fn lan_a_good_key_after_a_refused_key_joins() {
    let hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());
    let added = add_keyless(tmp.path(), "t", &hs.url, "node-g");
    assert!(added.status.success(), "the add: {}", text(&added.stderr));
    let refused = run_with_stdin(
        tmp.path(),
        &["network", "login", "t", "--auth-key-stdin"],
        "hskey-auth-invalid",
    );
    assert_eq!(
        refused.status.code(),
        Some(1),
        "the refused key: {}",
        text(&refused.stderr)
    );

    let key = hs.new_key();
    let out = run_with_stdin(
        tmp.path(),
        &["network", "login", "t", "--auth-key-stdin"],
        &key,
    );
    let stdout = text(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "the good key: {}",
        text(&out.stderr)
    );
    assert!(stdout.contains("joined \"t\""), "the done line: {stdout}");
    let show = show_json(tmp.path(), "t");
    assert_eq!(state_of(&show), "joined", "{show}");
}

/// A browser login after a refused key prints a login URL.
///
/// The refused key leaves its error text on the node. The browser login
/// then prints `Log in at: <url>` of the fixture within 25 s. The
/// register of that URL joins the node.
///
/// Falsification: let an error win over a URL in `login_progress`. The
/// old error ends the login, no URL line comes, and the case goes RED.
#[test]
fn lan_a_browser_login_after_a_refused_key_prints_the_url() {
    let hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());
    let added = add_keyless(tmp.path(), "t", &hs.url, "node-w");
    assert!(added.status.success(), "the add: {}", text(&added.stderr));
    let refused = run_with_stdin(
        tmp.path(),
        &["network", "login", "t", "--auth-key-stdin"],
        "hskey-auth-invalid",
    );
    assert_eq!(
        refused.status.code(),
        Some(1),
        "the refused key: {}",
        text(&refused.stderr)
    );

    let mut login = login_child(tmp.path(), "t");
    let url = first_url(&mut login);
    assert!(url.starts_with(&hs.url), "the URL names the fixture: {url}");
    hs.register_auth_url(&url);
    let status = login.wait(Duration::from_secs(30));
    assert_eq!(
        status.code(),
        Some(0),
        "the login ends joined: {:?}",
        login.seen
    );
    let show = show_json(tmp.path(), "t");
    assert_eq!(state_of(&show), "joined", "{show}");
}

/// The node key of one fixture row, as `nodes list` gives it.
fn node_key_of(node: &serde_json::Value) -> String {
    node["node_key"].as_str().unwrap_or_default().to_string()
}

/// A key login re-authenticates a node whose key the admin expired.
///
/// The node joins with a key, the fixture expires it, and `show` reads
/// `needs-auth`. A login with a second key exits 0 with the joined line
/// and no URL line. `show` reads `joined`. The node row keeps its ID and
/// its address, gets a valid expiry, and the login reports no identity
/// change. A second expiry and a third key repeat the round.
///
/// Falsification: skip the start with the key in `login` of the Go
/// overlay when the node holds a node key. The node keeps its expired
/// key, and the exit assertion goes RED.
#[test]
fn lan_login_with_a_key_reauths_an_expired_node() {
    let hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());
    let address = join_with_key(tmp.path(), &hs, "node-x");
    let first = hs.node_json("node-x").expect("the node is listed");
    eprintln!("the row after the join: {first}");

    for round in 1..=2 {
        hs.expire_node("node-x");
        let show = poll_show(tmp.path(), "t", Duration::from_secs(30), |show| {
            state_of(show) == "needs-auth"
        });
        eprintln!("round {round}: show after the expiry: {show}");
        eprintln!(
            "round {round}: the row after the expiry: {}",
            hs.node_json("node-x").unwrap_or_default()
        );
        assert_eq!(state_of(&show), "needs-auth", "round {round}: {show}");

        let key = hs.new_key();
        let since = Instant::now();
        let out = run_with_stdin(
            tmp.path(),
            &["network", "login", "t", "--auth-key-stdin"],
            &key,
        );
        let stdout = text(&out.stdout);
        let stderr = text(&out.stderr);
        eprintln!(
            "round {round}: login took {:?}, stdout {stdout:?}, stderr {stderr:?}",
            since.elapsed()
        );
        assert_eq!(out.status.code(), Some(0), "round {round}: {stderr}");
        assert!(stdout.contains("joined \"t\""), "the done line: {stdout}");
        assert!(!stdout.contains("Log in at:"), "no URL line: {stdout}");
        assert!(
            !stdout.contains("identity changed"),
            "no identity change: {stdout}"
        );
        let show = poll_show(tmp.path(), "t", Duration::from_secs(30), |show| {
            state_of(show) == "joined"
        });
        eprintln!("round {round}: show after the login: {show}");
        assert_eq!(state_of(&show), "joined", "round {round}: {show}");
        assert!(
            show["ips"]
                .as_array()
                .is_some_and(|ips| ips.iter().any(|ip| ip == address.as_str())),
            "round {round}: the same address: {show}"
        );
        let row = hs.node_json("node-x").expect("the node is listed");
        eprintln!("round {round}: the row after the login: {row}");
        assert_eq!(
            row["id"], first["id"],
            "round {round}: the same node: {row}"
        );
        assert!(!expired(&row), "round {round}: a valid key again: {row}");
        eprintln!(
            "round {round}: node key before {} after {}",
            node_key_of(&first),
            node_key_of(&row)
        );
    }
}

/// The exit codes of `login` and `logout`.
///
/// A Service runs with one stopped Tailscale profile and no fixture. An
/// unknown network gives 1 with `unknown_network`. A bad `--timeout`
/// value, `--watch` on `login` and on `logout`, and `set
/// --control-server` give the usage code 2.
///
/// Falsification: let `cmd_network_login` map an unknown network to the
/// usage code. The first assertion goes RED.
#[test]
fn exit_codes_of_login_and_logout() {
    let tmp = tempfile::TempDir::new().unwrap();
    plant_stopped_profile(tmp.path());
    let _svc = ServiceProcess::start(tmp.path());
    let unknown = run(tmp.path(), &["network", "login", "nothing"]);
    let stderr = text(&unknown.stderr);
    assert_eq!(unknown.status.code(), Some(1), "unknown_network: {stderr}");
    assert!(
        stderr.contains("nothing"),
        "the line names the network: {stderr}"
    );
    for args in [
        &["network", "login", "t", "--timeout", "x"][..],
        &["network", "login", "t", "--watch"][..],
        &["network", "logout", "t", "--watch"][..],
        &["network", "set", "t", "--control-server", "x"][..],
    ] {
        let out = run(tmp.path(), args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?}: {}",
            text(&out.stderr)
        );
    }
}

/// The local addresses of the UDP sockets of one process, as the hex
/// text of `/proc/net/udp` and `/proc/net/udp6`.
#[cfg(target_os = "linux")]
fn udp_binds(pid: u32) -> Vec<String> {
    let inodes: Vec<String> = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .expect("the descriptors of the server must read")
        .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
        .filter_map(|link| {
            let link = link.to_string_lossy().into_owned();
            Some(
                link.strip_prefix("socket:[")?
                    .strip_suffix(']')?
                    .to_string(),
            )
        })
        .collect();
    let mut binds = Vec::new();
    for table in ["udp", "udp6"] {
        let text = std::fs::read_to_string(format!("/proc/{pid}/net/{table}")).unwrap_or_default();
        for line in text.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if let (Some(local), Some(inode)) = (fields.get(1), fields.get(9))
                && inodes.iter().any(|known| known == inode)
            {
                binds.push((*local).to_string());
            }
        }
    }
    binds
}

/// Whether one local address of `/proc/net/udp` or `udp6` is a loopback
/// address.
#[cfg(target_os = "linux")]
fn is_loopback(local: &str) -> bool {
    let address = local.split(':').next().unwrap_or_default();
    match address.len() {
        // The table holds the IPv4 address in the byte order of the
        // host. On x86 and ARM the first byte 127 is the last two digits.
        8 => address.ends_with("7F"),
        32 => address == "00000000000000000000000001000000",
        _ => false,
    }
}

/// A headscale fixture keeps its sockets on the loopback address, and a
/// failed start names its cause.
///
/// The fixture starts a server. Each UDP socket of the server, the STUN
/// socket of the embedded relay included, binds a loopback address. A
/// start with a configuration file that does not exist then fails. The
/// panic names the exit status of the server and its last error line.
///
/// Falsification: let the fixture send the error output of the server to
/// the null device. The panic then holds no error line, and the cause
/// assertion goes RED.
#[cfg(target_os = "linux")]
#[test]
fn the_fixture_stays_on_the_loopback_and_names_a_failed_start() {
    let hs = HeadscaleFixture::start();
    let binds = udp_binds(hs.pid());
    assert!(!binds.is_empty(), "the server holds a STUN socket");
    assert!(
        binds.iter().all(|local| is_loopback(local)),
        "every UDP socket binds a loopback address: {binds:?}"
    );
    drop(hs);

    let dir = tempfile::TempDir::new().unwrap();
    let missing = dir.path().join("absent.yaml");
    let errors = dir.path().join("headscale.err");
    let bin = common::headscale_bin();
    let failed = std::panic::catch_unwind(|| {
        common::headscale::serve(&bin, missing.to_str().unwrap(), &errors, 9)
    });
    let message = match failed {
        Ok((mut child, _)) => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("a start without a configuration must fail");
        }
        Err(payload) => payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default(),
    };
    assert!(
        message.contains("left with exit status: 1"),
        "the panic names the exit status: {message}"
    );
    assert!(
        message.contains("absent.yaml"),
        "the panic names the error line of the server: {message}"
    );
}
