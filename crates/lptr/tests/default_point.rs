//! Command-line tests of the default Point in the connect commands.
//!
//! One Controller and its Targets run inside the test process, over the
//! loopback address. Each command reads a CLI config directory of its
//! case. No case advertises or browses on the local network.

mod common;

use std::io::Write;
use std::sync::Arc;

use common::default_point::{
    CONFIG_DIR_VAR, POINT_VAR, Points, config_text, first_err_line, run_in,
};
use common::services::{Fixture, Guard, Output, wait_for_output};
use lptr_cap_clipboard::platform::fake::MemoryPlatform;

/// The display name of the controlled Point of the one-Point cases.
const OFFICE: &str = "office";

/// The stderr line of a Point from the config.
fn config_line(name: &str, short_id: &str) -> String {
    format!("Point: {name} ({short_id})")
}

/// Whether any stderr line names a resolved Point.
fn has_point_line(output: &Output) -> bool {
    output
        .stderr
        .lines()
        .any(|line| line.starts_with("Point: "))
}

/// Start a detached session of a name on one Target, by its prefix.
async fn new_session(points: &Points, target: usize, name: &str) {
    let prefix = points.prefix(target, 8);
    let output = points
        .run(&[
            "terminal", "new", &prefix, "-d", "--name", name, "--shell", "/bin/sh",
        ])
        .await;
    assert_eq!(
        output.code, 0,
        "the session {name} must start: {}",
        output.stderr
    );
}

/// Store one Target as the default Point of the main config.
async fn use_point(points: &Points, target: usize) {
    let output = points
        .run(&["point", "use", &points.prefix(target, 8)])
        .await;
    assert_eq!(output.code, 0, "point use must pass: {}", output.stderr);
}

/// `terminal list`, `point ping`, and `point paths` use the default.
///
/// Each command reaches the default Point. Each prints the line of the
/// resolved Point first on stderr. Stdout holds the command output
/// alone.
///
/// Falsification: skip `announce` in `connect_point` of `main.rs`. The
/// stderr assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_commands_use_the_default() {
    let points = Points::start(&[OFFICE]).await;
    new_session(&points, 0, "work").await;
    use_point(&points, 0).await;
    let line = config_line(OFFICE, &points.short_id(0));

    let list = points.run(&["terminal", "list"]).await;
    assert_eq!(list.code, 0, "terminal list: {}", list.stderr);
    assert!(
        list.stdout_text().contains("work"),
        "the session of the Point"
    );
    assert_eq!(first_err_line(&list), line, "the line: {}", list.stderr);
    assert!(!list.stdout_text().contains("Point: "), "stdout is clean");

    let ping = points.run(&["point", "ping"]).await;
    assert_eq!(ping.code, 0, "point ping: {}", ping.stderr);
    assert!(
        ping.stdout_text().contains("probes sent"),
        "the ping summary: {}",
        ping.stdout_text()
    );
    assert_eq!(first_err_line(&ping), line, "the line: {}", ping.stderr);
    assert!(!ping.stdout_text().contains("Point: "), "stdout is clean");

    let paths = points.run(&["point", "paths"]).await;
    assert_eq!(paths.code, 0, "point paths: {}", paths.stderr);
    assert!(
        paths.stdout_text().contains("127.0.0.1"),
        "the path of the Point: {}",
        paths.stdout_text()
    );
    assert_eq!(first_err_line(&paths), line, "the line: {}", paths.stderr);
    assert!(!paths.stdout_text().contains("Point: "), "stdout is clean");
}

/// The positional wins over `LPTR_POINT`, and the variable over the config.
///
/// The config names Point A, and the variable names Point B. Each Point
/// holds a session of its own name. An empty variable counts as unset.
///
/// Falsification: read the config before the variable in
/// `resolve_point`. The first list then shows Point A and goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn value_order() {
    let points = Points::start(&["alpha", "beta"]).await;
    new_session(&points, 0, "on-alpha").await;
    new_session(&points, 1, "on-beta").await;
    use_point(&points, 0).await;
    let config = points.config();
    let beta = points.prefix(1, 8);
    let alpha = points.prefix(0, 8);

    let from_env = points
        .run_with(&config, &[(POINT_VAR, &beta)], &["terminal", "list"])
        .await;
    assert_eq!(from_env.code, 0, "the list: {}", from_env.stderr);
    let stdout = from_env.stdout_text();
    assert!(
        stdout.contains("on-beta") && !stdout.contains("on-alpha"),
        "{stdout}"
    );
    assert_eq!(
        first_err_line(&from_env),
        format!("Point: {beta} (LPTR_POINT)"),
        "the line: {}",
        from_env.stderr
    );

    let positional = points
        .run_with(
            &config,
            &[(POINT_VAR, &beta)],
            &["terminal", "list", &alpha],
        )
        .await;
    assert_eq!(positional.code, 0, "the list: {}", positional.stderr);
    let stdout = positional.stdout_text();
    assert!(
        stdout.contains("on-alpha") && !stdout.contains("on-beta"),
        "{stdout}"
    );
    assert!(
        !has_point_line(&positional),
        "no line: {}",
        positional.stderr
    );

    let empty = points
        .run_with(&config, &[(POINT_VAR, "")], &["terminal", "list"])
        .await;
    assert_eq!(empty.code, 0, "the list: {}", empty.stderr);
    let stdout = empty.stdout_text();
    assert!(
        stdout.contains("on-alpha") && !stdout.contains("on-beta"),
        "{stdout}"
    );
    assert_eq!(
        first_err_line(&empty),
        config_line("alpha", &points.short_id(0)),
        "the line: {}",
        empty.stderr
    );
}

/// No source of a Point gives exit 1 and the hint of `point use`.
///
/// The command fails before any request. Against a data directory with
/// no Service, it gives the same message, not the missing Service.
///
/// Falsification: let `resolve_point` send an empty Point to the
/// Service. The second command then names the missing Service and goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_default_names_point_use() {
    let points = Points::start(&[OFFICE]).await;
    let live = points.run(&["terminal", "list"]).await;
    assert_eq!(live.code, 1, "no default: {}", live.stderr);
    assert!(live.stderr.contains("lptr point use"), "{}", live.stderr);
    assert!(live.stdout.is_empty(), "no output");

    let empty = tempfile::TempDir::new().expect("an empty data directory");
    let none = run_in(empty.path(), &points.config(), &[], &["terminal", "list"]).await;
    assert_eq!(none.code, 1, "no default: {}", none.stderr);
    assert!(none.stderr.contains("lptr point use"), "{}", none.stderr);
    assert!(
        !none.stderr.contains("no service is running"),
        "no request reached a Service: {}",
        none.stderr
    );
}

/// A Point from the variable or the config that fails names its source.
///
/// The variable names no Point: the error names `LPTR_POINT`. A second
/// config names a Point that `point remove` removed: the error names
/// that config file and `point use`.
///
/// Falsification: return no note in `ResolvedPoint::error_note`. Both
/// source assertions go RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_default_names_the_source() {
    let points = Points::start(&[OFFICE, "gone"]).await;
    use_point(&points, 0).await;

    let unknown = points
        .run_with(
            &points.config(),
            &[(POINT_VAR, "zzzz")],
            &["terminal", "list"],
        )
        .await;
    assert_eq!(unknown.code, 1, "an unknown variable: {}", unknown.stderr);
    assert!(
        unknown.stderr.contains("came from the variable LPTR_POINT"),
        "the source: {}",
        unknown.stderr
    );

    let second = points.config_dir("second");
    let gone = points.prefix(1, 8);
    let stored = points
        .run_with(&second, &[], &["point", "use", &gone])
        .await;
    assert_eq!(stored.code, 0, "point use: {}", stored.stderr);
    let removed = points.run(&["point", "remove", &gone]).await;
    assert_eq!(removed.code, 0, "point remove: {}", removed.stderr);

    let stale = points.run_with(&second, &[], &["terminal", "list"]).await;
    assert_eq!(stale.code, 1, "a removed default: {}", stale.stderr);
    let path = second.join("config.toml").display().to_string();
    assert!(stale.stderr.contains(&path), "the path: {}", stale.stderr);
    assert!(
        stale.stderr.contains("lptr point use"),
        "the fix: {}",
        stale.stderr
    );
}

/// A session name that equals a Point prefix stays a session name.
///
/// The default is Point B. B holds a session whose name is the first
/// four characters of the ID of Point A. One value names that session
/// on B, never Point A.
///
/// Falsification: make the first value the Point when it matches a
/// controlled Point. The attach then goes to Point A and goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_name_equal_to_a_prefix() {
    let points = Points::start(&["alpha", "beta"]).await;
    let name = points.prefix(0, 4);
    new_session(&points, 1, &name).await;
    use_point(&points, 1).await;
    let line = config_line("beta", &points.short_id(1));

    let attach = points
        .run(&["terminal", "attach", &name, "--control"])
        .await;
    assert_eq!(attach.code, 0, "the attach: {}", attach.stderr);
    assert!(
        attach
            .stdout_text()
            .contains(&format!("\"name\":\"{name}\"")),
        "the session of B: {}",
        attach.stdout_text()
    );
    assert_eq!(first_err_line(&attach), line, "the line: {}", attach.stderr);

    let show = points.run(&["terminal", "show", &name]).await;
    assert_eq!(show.code, 0, "the show: {}", show.stderr);
    assert!(show.stdout_text().contains(&name), "{}", show.stdout_text());
    assert_eq!(first_err_line(&show), line, "the line: {}", show.stderr);

    let on_alpha = points
        .run(&["terminal", "list", &points.prefix(0, 8)])
        .await;
    assert_eq!(on_alpha.code, 0, "the list of A: {}", on_alpha.stderr);
    assert!(
        !on_alpha.stdout_text().contains(&name),
        "Point A holds no such session: {}",
        on_alpha.stdout_text()
    );
}

/// The JSON output stays valid when the stderr line appears.
///
/// Without a Point, stdout parses as JSON and stderr holds the line.
/// With a Point, the line is absent.
///
/// Falsification: print the line on stdout in `ResolvedPoint::announce`.
/// The JSON parse goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn json_stdout_stays_valid() {
    let points = Points::start(&[OFFICE]).await;
    use_point(&points, 0).await;
    let line = config_line(OFFICE, &points.short_id(0));

    for arguments in [
        &["terminal", "list", "--json"][..],
        &["point", "paths", "--json"],
    ] {
        let output = points.run(arguments).await;
        assert_eq!(output.code, 0, "{arguments:?}: {}", output.stderr);
        let _: serde_json::Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|e| panic!("{arguments:?}: stdout is JSON: {e}"));
        assert_eq!(first_err_line(&output), line, "{arguments:?}: the line");
    }

    let prefix = points.prefix(0, 8);
    let named = points.run(&["terminal", "list", &prefix, "--json"]).await;
    assert_eq!(named.code, 0, "the list: {}", named.stderr);
    let _: serde_json::Value = serde_json::from_slice(&named.stdout).expect("stdout is JSON");
    assert!(!has_point_line(&named), "no line: {}", named.stderr);
}

/// The rows with an explicit Point refuse an omitted Point.
///
/// Each is a usage error with exit 2. The data directory has no Service,
/// so a request would give the missing Service instead.
///
/// Falsification: make `<point>` optional on `grant show` and send the
/// default. The command then exits 1 and goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explicit_rows_refuse_omission() {
    let empty = tempfile::TempDir::new().expect("an empty data directory");
    let config = empty.path().join("config");
    std::fs::create_dir(&config).expect("the config directory");
    std::fs::write(
        config.join("config.toml"),
        "[default_point]\nid = \"abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst\"\n\
         name = \"office\"\nset_at = \"2026-10-02T08:00:00Z\"\n",
    )
    .expect("the config file");

    for arguments in [
        &["point", "remove"][..],
        &["control", "request"],
        &["grant", "add"],
        &["grant", "show"],
        &["grant", "revoke"],
    ] {
        let output = run_in(empty.path(), &config, &[], arguments).await;
        assert_eq!(output.code, 2, "{arguments:?}: {}", output.stderr);
        assert!(
            !output.stderr.contains("no service is running"),
            "{arguments:?}: no request: {}",
            output.stderr
        );
    }
}

/// A config file that does not parse fails the command and stays.
///
/// `terminal list` and `point use` each exit 1 with the error of the
/// config and its path. The file keeps its bytes, and no other file
/// appears.
///
/// Falsification: treat a broken file as empty in `CliConfig::load`. The
/// exit assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn config_invalid() {
    let points = Points::start(&[OFFICE]).await;
    let config = points.config();
    std::fs::create_dir(&config).expect("the config directory");
    let file = config.join("config.toml");
    std::fs::write(&file, "[default_point\n").expect("the broken file");
    let path = file.display().to_string();

    for arguments in [&["terminal", "list"][..], &["point", "use"]] {
        let output = points.run(arguments).await;
        assert_eq!(output.code, 1, "{arguments:?}: {}", output.stderr);
        assert!(
            output.stderr.contains("not a valid TOML document"),
            "{arguments:?}: the config error: {}",
            output.stderr
        );
        assert!(output.stderr.contains(&path), "{arguments:?}: the path");
    }
    assert_eq!(
        config_text(&config).as_deref(),
        Some("[default_point\n"),
        "nothing is written"
    );
    let names: Vec<_> = std::fs::read_dir(&config)
        .expect("the directory")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    assert_eq!(names.len(), 1, "no other file: {names:?}");
}

/// Run one command of the Controller with the main config and text on
/// the standard input.
async fn run_with_input(points: &Points, arguments: &[&str], input: &[u8]) -> Output {
    let mut command = Fixture::command(points.controller.dir(), "C");
    command
        .env(CONFIG_DIR_VAR, points.config())
        .env_remove(POINT_VAR)
        .stdin(std::process::Stdio::piped())
        .args(arguments);
    let mut child = command.spawn().expect("the lptr binary must start");
    let mut stdin = child.stdin.take().expect("the input must be piped");
    stdin
        .write_all(input)
        .expect("the input must reach the command");
    drop(stdin);
    wait_for_output(Guard::new(child)).await
}

/// Give one Target a clipboard in memory.
fn fake_clipboard(points: &Points, target: usize) -> Arc<MemoryPlatform> {
    let fake = Arc::new(MemoryPlatform::new());
    points.targets[target]
        .daemon()
        .clipboard()
        .use_platform_for_test(Box::new(Arc::clone(&fake)))
        .expect("the fake clipboard must start");
    fake
}

/// `clipboard set` reads its values by their count, not by their look.
///
/// The default is Point B. One value that equals a prefix of Point A is
/// the text, and it lands on B. With `--stdin` the one value is the
/// Point, so the stdin text lands on A.
///
/// Falsification: make the one value the Point when it looks like a
/// prefix in the `clipboard set` arm of `main.rs`. The first write then
/// goes to A, and the write count of B goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clipboard_set_count_rule() {
    let points = Points::start(&["alpha", "beta"]).await;
    let alpha = fake_clipboard(&points, 0);
    let beta = fake_clipboard(&points, 1);
    let prefix = points.prefix(0, 4);
    use_point(&points, 1).await;
    let line = config_line("beta", &points.short_id(1));

    let as_text = points.run(&["clipboard", "set", &prefix]).await;
    assert_eq!(as_text.code, 0, "the set of the text: {}", as_text.stderr);
    assert_eq!(
        first_err_line(&as_text),
        line,
        "the line: {}",
        as_text.stderr
    );
    assert_eq!(beta.writes(), 1, "the text lands on B");
    assert_eq!(
        beta.item().text.as_deref(),
        Some(prefix.as_bytes()),
        "the text is the prefix itself"
    );
    assert_eq!(alpha.writes(), 0, "Point A gets no write");

    let as_point = run_with_input(
        &points,
        &["clipboard", "set", "--stdin", &prefix],
        b"from stdin",
    )
    .await;
    assert_eq!(as_point.code, 0, "the set on A: {}", as_point.stderr);
    assert!(
        !has_point_line(&as_point),
        "a positional Point prints no line: {}",
        as_point.stderr
    );
    assert_eq!(alpha.writes(), 1, "the stdin text lands on A");
    assert_eq!(
        alpha.item().text.as_deref(),
        Some(&b"from stdin"[..]),
        "the text comes from stdin"
    );
    assert_eq!(beta.writes(), 1, "Point B keeps its one write");
}

/// `file ls` reads the Point from the `<point>:` prefix alone.
///
/// The default is Point B, whose home holds a folder named like a
/// prefix of Point A. `abcd:` lists the home of A. `abcd` is the folder
/// of B.
///
/// Falsification: make `split_remote` take a bare prefix as the Point.
/// The second listing then shows the home of A, and the assertion of
/// the folder content goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_ls_prefix_rule() {
    let points = Points::start(&["alpha", "beta"]).await;
    let prefix = points.prefix(0, 4);
    let homes = tempfile::TempDir::new().expect("the homes must exist");
    let home_a = homes.path().join("alpha");
    let home_b = homes.path().join("beta");
    std::fs::create_dir_all(home_a.join("docs")).expect("the home of A");
    std::fs::create_dir_all(home_b.join(&prefix)).expect("the folder of B");
    std::fs::write(home_a.join("on-alpha.txt"), b"a").expect("a file of A");
    std::fs::write(home_b.join(&prefix).join("inside.txt"), b"b").expect("a file of B");
    points.targets[0].daemon().files().set_home(home_a);
    points.targets[1].daemon().files().set_home(home_b);
    use_point(&points, 1).await;
    let line = config_line("beta", &points.short_id(1));

    let with_colon = points.run(&["file", "ls", &format!("{prefix}:")]).await;
    assert_eq!(with_colon.code, 0, "the home of A: {}", with_colon.stderr);
    let listed = with_colon.stdout_text();
    assert!(listed.contains("on-alpha.txt"), "the home of A: {listed}");
    assert!(listed.contains("docs"), "the home of A: {listed}");
    assert!(
        !listed.contains("inside.txt"),
        "not the folder of B: {listed}"
    );
    assert!(
        !has_point_line(&with_colon),
        "a prefix in the argument prints no line: {}",
        with_colon.stderr
    );

    let bare = points.run(&["file", "ls", &prefix]).await;
    assert_eq!(bare.code, 0, "the folder of B: {}", bare.stderr);
    let listed = bare.stdout_text();
    assert!(listed.contains("inside.txt"), "the folder of B: {listed}");
    assert!(
        !listed.contains("on-alpha.txt"),
        "not the home of A: {listed}"
    );
    assert_eq!(first_err_line(&bare), line, "the line: {}", bare.stderr);
}
