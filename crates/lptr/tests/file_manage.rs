//! Command-line tests of `lptr file mkdir`, `file touch`, `file mv`, and
//! `file rm`.
//!
//! One Target and one Controller run inside the test process, over the
//! loopback address. The Target serves a fixture home in a temporary
//! folder on the local disk. No case advertises or browses on the local
//! network, and no case reads the home of the host.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use common::services::{Fixture, Guard, Output, wait_for_output_within};

/// One Target with a fixture home and one Controller.
struct Manage {
    /// The Target and the Controller.
    fixture: Fixture,
    /// The folder that holds the home of the Target.
    root: tempfile::TempDir,
}

impl Manage {
    /// Start the two Services and set the home of the Target.
    async fn start() -> Self {
        let fixture = Fixture::start(1).await;
        let root = tempfile::TempDir::new().expect("the fixture root must exist");
        std::fs::create_dir(root.path().join("home")).expect("the home must exist");
        fixture
            .target
            .daemon()
            .files()
            .set_home(root.path().join("home"));
        Self { fixture, root }
    }

    /// The home of the Target.
    fn home(&self) -> PathBuf {
        self.root.path().join("home")
    }

    /// One remote argument: the Target prefix, a colon, and the path.
    fn remote(&self, path: &str) -> String {
        format!("{}:{path}", self.fixture.target_prefix())
    }

    /// A valid prefix that names no Point of this case.
    fn other_prefix(&self) -> String {
        let prefix = self.fixture.target_prefix().to_ascii_lowercase();
        if prefix.starts_with('z') {
            "aaaaaaaa".to_string()
        } else {
            "zzzzzzzz".to_string()
        }
    }

    /// Run one `file` command of the Controller and take its output.
    async fn file(&self, arguments: &[&str]) -> Output {
        self.file_env(&[], arguments).await
    }

    /// Run one `file` command with extra variables and take its output.
    async fn file_env(&self, variables: &[(&str, &str)], arguments: &[&str]) -> Output {
        let mut command = Fixture::command(self.fixture.controllers[0].dir(), "C");
        command
            .current_dir(self.root.path())
            .env_remove("LPTR_POINT")
            .envs(variables.iter().copied())
            .arg("file")
            .args(arguments);
        let child = command.spawn().expect("the lptr binary must start");
        wait_for_output_within(Guard::new(child), common::services::CLI_BOUND).await
    }
}

/// The one JSON document of an output.
fn json_of(output: &Output) -> serde_json::Value {
    assert_eq!(output.code, 0, "the command must pass: {}", output.stderr);
    serde_json::from_slice(&output.stdout).expect("the output must be JSON")
}

/// The text of a path as the commands print it.
fn text(path: &Path) -> String {
    path.display().to_string()
}

/// `mkdir` makes the folder and prints its absolute path. A second
/// `mkdir` gives `exists`. `touch` creates an empty file, and a second
/// `touch` moves its time forward.
///
/// Falsification: make the folder with `create_dir_all` in the
/// provider. The second `mkdir` then passes, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mkdir_and_touch() {
    let manage = Manage::start().await;
    let folder = manage.home().join("d");

    let made = manage.file(&["mkdir", &manage.remote("d")]).await;
    assert_eq!(made.code, 0, "{}", made.stderr);
    assert_eq!(made.stdout_text(), format!("{}\n", text(&folder)));
    assert!(folder.is_dir(), "the folder exists");

    let again = manage.file(&["mkdir", &manage.remote("d")]).await;
    assert_eq!(again.code, 1, "an existing name fails");
    assert!(
        again
            .stderr
            .contains(&format!("{} already exists", text(&folder))),
        "{}",
        again.stderr
    );

    let file = manage.home().join("f");
    let touched = manage.file(&["touch", &manage.remote("f")]).await;
    assert_eq!(touched.code, 0, "{}", touched.stderr);
    assert_eq!(touched.stdout_text(), format!("{}\n", text(&file)));
    assert_eq!(std::fs::metadata(&file).expect("stat").len(), 0, "empty");

    // An old time in place of a wait of two seconds.
    let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_767_323_045);
    std::fs::File::options()
        .write(true)
        .open(&file)
        .expect("open")
        .set_modified(old)
        .expect("the old time must apply");
    let before = SystemTime::now() - Duration::from_secs(5);
    let retouched = manage.file(&["touch", &manage.remote("f")]).await;
    assert_eq!(retouched.code, 0, "{}", retouched.stderr);
    let modified = std::fs::metadata(&file)
        .expect("stat")
        .modified()
        .expect("a time");
    assert!(modified > before, "the time moves forward: {modified:?}");
}

/// `mv` renames, refuses an existing target, replaces it with
/// `--overwrite`, and refuses two Points before any stream. A path
/// without a prefix takes the default Point and must match too.
///
/// Falsification: let the same-Point check pass every two paths. The fourth
/// command then moves `b` on the Target with exit 0, and the test goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mv() {
    let manage = Manage::start().await;
    let home = manage.home();
    std::fs::write(home.join("a"), b"A").expect("write");
    std::fs::write(home.join("b"), b"B").expect("write");

    let moved = manage
        .file(&["mv", &manage.remote("a"), &manage.remote("c")])
        .await;
    assert_eq!(moved.code, 0, "{}", moved.stderr);
    assert_eq!(
        moved.stdout_text(),
        format!(
            "moved {} to {}\n",
            text(&home.join("a")),
            text(&home.join("c"))
        )
    );
    assert!(!home.join("a").exists());
    assert_eq!(std::fs::read(home.join("c")).expect("read"), b"A");

    let refused = manage
        .file(&["mv", &manage.remote("c"), &manage.remote("b")])
        .await;
    assert_eq!(refused.code, 1, "an existing target fails");
    assert!(
        refused.stderr.contains("already exists"),
        "{}",
        refused.stderr
    );
    assert_eq!(std::fs::read(home.join("b")).expect("read"), b"B");
    assert_eq!(std::fs::read(home.join("c")).expect("read"), b"A");

    let replaced = manage
        .file(&[
            "mv",
            &manage.remote("c"),
            &manage.remote("b"),
            "--overwrite",
        ])
        .await;
    assert_eq!(replaced.code, 0, "{}", replaced.stderr);
    assert_eq!(std::fs::read(home.join("b")).expect("read"), b"A");
    assert!(!home.join("c").exists());

    let other = format!("{}:c", manage.other_prefix());
    let crossed = manage.file(&["mv", &manage.remote("b"), &other]).await;
    assert_eq!(crossed.code, 2, "two Points: {}", crossed.stderr);
    assert!(
        crossed
            .stderr
            .contains("file mv works on one point. The source and the target name two points."),
        "{}",
        crossed.stderr
    );
    assert!(home.join("b").exists(), "nothing moved");

    // The default Point names another Point than the prefix.
    let defaulted = manage
        .file_env(
            &[("LPTR_POINT", &manage.other_prefix())],
            &["mv", &manage.remote("b"), "e"],
        )
        .await;
    assert_eq!(
        defaulted.code, 2,
        "a default of another Point: {}",
        defaulted.stderr
    );
    assert!(home.join("b").exists() && !home.join("e").exists());
}

/// `rm` removes a file, refuses a folder with content, and removes it
/// with `-r`. An empty path after the colon is a usage error before any
/// stream. `~` still names the home in a plan.
///
/// Falsification: drop the empty check of the command line. The empty
/// path then reaches the Target, which answers `name_invalid` with exit
/// 1, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rm() {
    let manage = Manage::start().await;
    let home = manage.home();
    std::fs::write(home.join("f"), b"F").expect("write");
    std::fs::create_dir(home.join("dir")).expect("mkdir");
    std::fs::write(home.join("dir/child"), b"C").expect("write");

    let removed = manage.file(&["rm", &manage.remote("f")]).await;
    assert_eq!(removed.code, 0, "{}", removed.stderr);
    assert_eq!(
        removed.stdout_text(),
        format!("removed {}: 1 path(s) in total\n", text(&home.join("f")))
    );
    assert!(!home.join("f").exists());

    let refused = manage.file(&["rm", &manage.remote("dir")]).await;
    assert_eq!(refused.code, 1, "a folder with content needs -r");
    assert!(
        refused.stderr.contains(&format!(
            "the folder {} is not empty",
            text(&home.join("dir"))
        )),
        "{}",
        refused.stderr
    );
    assert_eq!(std::fs::read(home.join("dir/child")).expect("read"), b"C");

    let recursive = manage.file(&["rm", &manage.remote("dir"), "-r"]).await;
    assert_eq!(recursive.code, 0, "{}", recursive.stderr);
    assert!(
        recursive.stdout_text().contains("2 path(s) in total"),
        "{}",
        recursive.stdout_text()
    );
    assert!(!home.join("dir").exists());

    std::fs::write(home.join("keep"), b"K").expect("write");
    let empty = manage.file(&["rm", &manage.remote(""), "-r"]).await;
    assert_eq!(empty.code, 2, "an empty path: {}", empty.stderr);
    assert!(
        empty
            .stderr
            .contains("file rm needs a path after the colon. To name the home folder, write ~."),
        "{}",
        empty.stderr
    );
    assert!(home.join("keep").exists(), "the home keeps its content");

    let planned = manage
        .file(&["rm", &manage.remote("~"), "-r", "--dry-run"])
        .await;
    assert_eq!(planned.code, 0, "{}", planned.stderr);
    assert!(
        planned
            .lines()
            .contains(&format!("would remove {}", text(&home))),
        "~ names the home: {}",
        planned.stdout_text()
    );
    assert!(home.join("keep").exists(), "a dry run changes nothing");
}

/// `rm --dry-run` lists the 12 paths of a tree and `mv --dry-run` the
/// one path that moves. Nothing changes.
///
/// Falsification: ignore `dry_run` in the provider. The tree then goes,
/// and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dry_run() {
    let manage = Manage::start().await;
    let home = manage.home();
    let tree = home.join("tree");
    std::fs::create_dir_all(tree.join("x/y")).expect("mkdir");
    for index in 0..9 {
        std::fs::write(tree.join(format!("x/y/f{index}")), b"f").expect("write");
    }
    std::fs::write(home.join("a"), b"A").expect("write");

    let planned = manage
        .file(&["rm", &manage.remote("tree"), "-r", "--dry-run"])
        .await;
    assert_eq!(planned.code, 0, "{}", planned.stderr);
    let lines = planned.lines();
    assert_eq!(lines.len(), 12, "the folder and 11 paths: {lines:?}");
    assert!(lines.iter().all(|line| line.starts_with("would remove ")));
    assert!(lines.contains(&format!("would remove {}", text(&tree))));
    assert!(tree.join("x/y/f8").exists(), "the tree stays");

    let moved = manage
        .file(&["mv", &manage.remote("a"), &manage.remote("b"), "--dry-run"])
        .await;
    assert_eq!(moved.code, 0, "{}", moved.stderr);
    assert_eq!(
        moved.lines(),
        vec![format!("would move {}", text(&home.join("a")))]
    );

    let listed = manage.file(&["ls", &manage.remote("")]).await;
    assert_eq!(listed.code, 0, "{}", listed.stderr);
    let listing = listed.stdout_text();
    assert!(
        listing.contains("tree") && listing.contains('a'),
        "{listing}"
    );
    assert!(home.join("a").exists() && !home.join("b").exists());
}

/// Each manage command with `--json` reports the absolute paths. A
/// folder that the user cannot change gives `permission_denied` with
/// the path and exit 1. Each of the four commands does so.
///
/// Falsification: drop the `from` field of the `mv` JSON. The document
/// then misses the old path, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn errors_and_json() {
    let manage = Manage::start().await;
    let home = manage.home();
    let path_of = |name: &str| text(&home.join(name));

    let made = json_of(&manage.file(&["mkdir", &manage.remote("d"), "--json"]).await);
    assert_eq!(
        made,
        serde_json::json!({"type": "done", "path": path_of("d")})
    );
    let touched = json_of(&manage.file(&["touch", &manage.remote("f"), "--json"]).await);
    assert_eq!(
        touched,
        serde_json::json!({"type": "done", "path": path_of("f")})
    );
    let moved = json_of(
        &manage
            .file(&["mv", &manage.remote("f"), &manage.remote("g"), "--json"])
            .await,
    );
    assert_eq!(
        moved,
        serde_json::json!({"type": "done", "from": path_of("f"), "to": path_of("g")})
    );
    let planned = json_of(
        &manage
            .file(&["rm", &manage.remote("g"), "--dry-run", "--json"])
            .await,
    );
    assert_eq!(
        planned,
        serde_json::json!({"type": "plan", "entries": [{"path": path_of("g")}], "more": 0})
    );
    let removed = json_of(&manage.file(&["rm", &manage.remote("g"), "--json"]).await);
    assert_eq!(
        removed,
        serde_json::json!({"type": "removed", "path": path_of("g"), "count": 1})
    );

    let locked = home.join("locked");
    std::fs::create_dir(&locked).expect("mkdir");
    std::fs::write(locked.join("x"), b"x").expect("write");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o555)).expect("chmod");
    // The superuser passes every permission check.
    let denied = std::fs::write(locked.join("probe"), b"").is_err();
    let mut outputs = Vec::new();
    for arguments in [
        vec!["mkdir", "locked/d"],
        vec!["touch", "locked/new"],
        vec!["mv", "locked/x", "locked/y"],
        vec!["rm", "locked/x"],
    ] {
        let mut all: Vec<String> = vec![arguments[0].to_string()];
        all.extend(arguments[1..].iter().map(|path| manage.remote(path)));
        all.push("--json".to_string());
        let borrowed: Vec<&str> = all.iter().map(String::as_str).collect();
        outputs.push(manage.file(&borrowed).await);
    }
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    if !denied {
        return;
    }
    for output in &outputs {
        assert_eq!(output.code, 1, "{}", output.stderr);
        assert!(
            output
                .stderr
                .contains(&format!("permission denied: {}", text(&locked))),
            "the error names the path: {}",
            output.stderr
        );
        assert!(output.stdout.is_empty(), "no JSON on a failure");
    }
}
