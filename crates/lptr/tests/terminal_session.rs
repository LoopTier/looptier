//! Command-line tests of `lptr terminal new` and `lptr terminal list`.
//!
//! One Controller and one Target run inside the test process. The Target
//! starts its session holder from the `lptr` binary of this build. A guard
//! ends that holder at the end of each case.

mod common;

use std::os::unix::fs::PermissionsExt;

use common::holders::HolderGuard;
use common::services::{Fixture, Output};
use lptr::i18n::Catalog;
use lptr_cap_terminal::session_msg::MAX_NAME_CHARS;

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
