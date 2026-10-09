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
use std::time::{Duration, Instant, SystemTime};

use common::services::{Fixture, Guard, Output, wait_for_output_within};

/// The usage line of an empty `file rm` path, with its prefix.
const RM_EMPTY_LINE: &str =
    "error: file rm needs a path. An empty path names no file. To name the home folder, write ~.";

/// The usage line of an empty `file mv` path, with its prefix.
const MV_EMPTY_LINE: &str = "error: file mv needs a path on both sides. An empty path names no file. To name the home folder, write ~.";

/// The bound of one state that a removal case waits for.
const STATE_BOUND: Duration = Duration::from_secs(20);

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
        let child = self.spawn_env(variables, arguments);
        wait_for_output_within(child, common::services::CLI_BOUND).await
    }

    /// Start one `file` command with extra variables.
    fn spawn_env(&self, variables: &[(&str, &str)], arguments: &[&str]) -> Guard {
        let mut command = Fixture::command(self.fixture.controllers[0].dir(), "C");
        command
            .current_dir(self.root.path())
            .env_remove("LPTR_POINT")
            .envs(variables.iter().copied())
            .arg("file")
            .args(arguments);
        Guard::new(command.spawn().expect("the lptr binary must start"))
    }

    /// Start a `file rm -r` of `tree` while each entry of the Target
    /// takes `delay`.
    fn slow_rm(&self, delay: Duration) -> Guard {
        self.fixture.target.daemon().files().slow_removal(delay);
        self.spawn_env(&[], &["rm", &self.remote("tree"), "-r"])
    }

    /// Make the folder `tree` with `files` files and one link to a
    /// folder outside the tree. The answer is the outside file.
    fn tree(&self, files: usize) -> PathBuf {
        let tree = self.home().join("tree");
        std::fs::create_dir(&tree).expect("mkdir");
        for index in 0..files {
            std::fs::write(tree.join(format!("f{index:03}")), b"x").expect("write");
        }
        let outside = self.home().join("outside");
        std::fs::create_dir(&outside).expect("mkdir");
        std::fs::write(outside.join("keep.txt"), b"KEEP").expect("write");
        std::os::unix::fs::symlink(&outside, tree.join("link")).expect("link");
        outside.join("keep.txt")
    }

    /// The number of entries in `tree`, and one for the folder itself.
    fn tree_paths(&self) -> u64 {
        match std::fs::read_dir(self.home().join("tree")) {
            Ok(entries) => entries.count() as u64 + 1,
            Err(_) => 0,
        }
    }
}

/// Send one signal to a running command.
fn signal(guard: &Guard, name: &str) {
    let pid = guard.pid().expect("the command runs").to_string();
    let status = std::process::Command::new("kill")
        .args([name, &pid])
        .status()
        .expect("kill must run");
    assert!(status.success(), "the signal {name} must reach the command");
}

/// Wait until `ready` holds, inside `bound`.
async fn wait_until(bound: Duration, what: &str, mut ready: impl FnMut() -> bool) {
    let started = Instant::now();
    while !ready() {
        assert!(started.elapsed() < bound, "{what} inside {bound:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Wait until a command ends, inside `bound`, and give its output.
async fn ended_within(guard: Guard, bound: Duration) -> Output {
    wait_for_output_within(guard, bound).await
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
    let crossed_lines: Vec<&str> = crossed.stderr.lines().collect();
    assert_eq!(
        crossed_lines,
        vec!["error: file mv works on one point. The source and the target name two points."],
        "the one usage line"
    );
    assert!(home.join("b").exists(), "nothing moved");

    // An empty path on either side is a usage error before any stream.
    for (from, to) in [
        (manage.remote(""), manage.remote("x")),
        (manage.remote("b"), manage.remote("")),
        (manage.remote("b"), String::new()),
    ] {
        let empty = manage.file(&["mv", &from, &to]).await;
        assert_eq!(empty.code, 2, "{from} {to}: {}", empty.stderr);
        assert_eq!(
            empty.stderr.lines().collect::<Vec<_>>(),
            vec![MV_EMPTY_LINE],
            "the usage line of {from:?} {to:?}"
        );
    }
    assert!(home.join("b").exists() && !home.join("x").exists());

    // The same Point in upper case and in lower case passes the check.
    let upper = format!("{}:b", manage.fixture.target_prefix().to_ascii_uppercase());
    let lower = format!("{}:b2", manage.fixture.target_prefix().to_ascii_lowercase());
    let cased = manage.file(&["mv", &upper, &lower]).await;
    assert_eq!(cased.code, 0, "one Point in two cases: {}", cased.stderr);
    assert!(!home.join("b").exists());
    assert_eq!(std::fs::read(home.join("b2")).expect("read"), b"A");
    std::fs::rename(home.join("b2"), home.join("b")).expect("rename back");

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
    assert_eq!(
        defaulted.stderr.lines().collect::<Vec<_>>(),
        crossed_lines,
        "the default Point gives the same usage error"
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
    for empty_path in [manage.remote(""), String::new()] {
        let empty = manage.file(&["rm", &empty_path, "-r"]).await;
        assert_eq!(empty.code, 2, "an empty path: {}", empty.stderr);
        assert_eq!(
            empty.stderr.lines().collect::<Vec<_>>(),
            vec![RM_EMPTY_LINE],
            "the usage line fits {empty_path:?}"
        );
    }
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
    let mut lines = planned.lines();
    lines.sort();
    let mut expected: Vec<String> = ["", "/x", "/x/y"]
        .iter()
        .map(|rest| format!("would remove {}{rest}", text(&tree)))
        .collect();
    expected.extend((0..9).map(|index| format!("would remove {}/x/y/f{index}", text(&tree))));
    expected.sort();
    assert_eq!(lines, expected, "the folder and its 11 paths, each once");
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
    // Each error names the path that the call failed on. That is the new
    // name for `mkdir`, `touch`, and `mv`, and the removed name for `rm`.
    for (output, name) in outputs.iter().zip(["d", "new", "y", "x"]) {
        assert_eq!(output.code, 1, "{}", output.stderr);
        assert_eq!(
            output.stderr.lines().collect::<Vec<_>>(),
            vec![format!(
                "error: permission denied: {}",
                text(&locked.join(name))
            )],
            "the error names the path"
        );
        assert!(output.stdout.is_empty(), "no JSON on a failure");
    }
}

/// A removal that takes longer than the fixed wait of 10 s ends with its
/// count and exit 0. The link in the tree goes as a link, and the folder
/// behind it keeps its file.
///
/// Falsification: let the Target send no `removing` first. The Service
/// then waits 10 s for the first answer. The command fails with the
/// silent Target, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rm_longer_than_the_fixed_wait() {
    let manage = Manage::start().await;
    let keep = manage.tree(8);
    let tree = manage.home().join("tree");
    let started = Instant::now();
    let guard = manage.slow_rm(Duration::from_millis(1_100));
    let output = ended_within(guard, Duration::from_secs(60)).await;
    let elapsed = started.elapsed();
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert!(elapsed > Duration::from_secs(10), "{elapsed:?}");
    assert_eq!(
        output.lines(),
        vec![format!("removed {}: 10 path(s) in total", text(&tree))],
        "the folder, eight files, and the link"
    );
    assert!(!tree.exists());
    assert_eq!(std::fs::read(&keep).expect("the file stays"), b"KEEP");
}

/// The first Ctrl-C stops a removal before the next entry of the
/// Target. The command prints the count on stderr and exits 1. The rest
/// of the tree stays, and the Target removes nothing more.
///
/// Falsification: let the Service drop the stop input of the client.
/// The Target then removes the whole tree, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rm_ctrl_c_stops_the_removal() {
    let manage = Manage::start().await;
    let keep = manage.tree(40);
    let tree = manage.home().join("tree");
    let before = manage.tree_paths();
    let guard = manage.slow_rm(Duration::from_millis(200));
    wait_until(STATE_BOUND, "three paths go", || {
        manage.tree_paths() <= before - 3
    })
    .await;
    signal(&guard, "-INT");
    let output = ended_within(guard, Duration::from_secs(10)).await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert!(output.stdout.is_empty(), "the count goes to stderr");
    let left = manage.tree_paths();
    let count = before - left;
    assert_eq!(
        output.stderr.lines().collect::<Vec<_>>(),
        vec![format!(
            "stopped the removal of {}: {count} path(s) removed, the rest stays",
            text(&tree)
        )],
        "the one line names the paths that went"
    );
    assert!(left > 1, "the rest stays: {left}");
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    assert_eq!(manage.tree_paths(), left, "the Target removes nothing more");
    assert_eq!(std::fs::read(&keep).expect("the file stays"), b"KEEP");
}

/// A second Ctrl-C ends the command at once with 130, before the count
/// arrives. A command that ends without a stop closes the stream. That
/// close stops the Target before its next entry too.
///
/// Falsification: let the Target ignore the close of the stream during
/// a removal. After the killed command the tree then keeps shrinking,
/// and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rm_second_ctrl_c_and_a_closed_stream() {
    let manage = Manage::start().await;
    manage.tree(20);
    let before = manage.tree_paths();
    let mut guard = manage.slow_rm(Duration::from_millis(3_000));
    wait_until(STATE_BOUND, "one path goes", || {
        manage.tree_paths() < before
    })
    .await;
    signal(&guard, "-INT");
    tokio::time::sleep(Duration::from_millis(200)).await;
    signal(&guard, "-INT");
    let second = Instant::now();
    let mut code = None;
    wait_until(Duration::from_secs(2), "the command ends at once", || {
        code = guard.try_code();
        code.is_some()
    })
    .await;
    assert_eq!(code, Some(130), "a second Ctrl-C exits 130");
    assert!(second.elapsed() < Duration::from_secs(2));

    // A command that ends without a stop: only the close reaches the
    // Target.
    let left = manage.tree_paths();
    std::fs::remove_dir_all(manage.home().join("tree")).expect("clean");
    std::fs::remove_dir_all(manage.home().join("outside")).expect("clean");
    manage.tree(20);
    assert!(left > 1, "the first command left the rest: {left}");
    let guard = manage.slow_rm(Duration::from_millis(500));
    wait_until(STATE_BOUND, "two paths go", || {
        manage.tree_paths() <= before - 2
    })
    .await;
    signal(&guard, "-KILL");
    drop(guard);
    // The Target sees the close and stops before its next entry.
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let stopped = manage.tree_paths();
    tokio::time::sleep(Duration::from_millis(2_000)).await;
    assert_eq!(
        manage.tree_paths(),
        stopped,
        "the Target removes nothing more"
    );
    assert!(stopped > 1, "the rest stays: {stopped}");
}

/// After the first Ctrl-C the command waits at most 5 s for the count.
/// The Target here sends no count in that time. The command then exits
/// 1 with the line without a count.
///
/// Falsification: let the command wait for the count with no bound.
/// The command then ends only with the late answer, and the test goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rm_waits_five_seconds_for_the_count() {
    let manage = Manage::start().await;
    manage.tree(5);
    let before = manage.tree_paths();
    let guard = manage.slow_rm(Duration::from_millis(9_000));
    // The first entry check holds the walk for 9 s. The command thus
    // asks for the stop while the Target sleeps.
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    signal(&guard, "-INT");
    let asked = Instant::now();
    let output = ended_within(guard, Duration::from_secs(20)).await;
    let elapsed = asked.elapsed();
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert_eq!(
        output.stderr.lines().collect::<Vec<_>>(),
        vec!["stopped the removal. The target point sent no count within 5 seconds."]
    );
    // A scheduling allowance of 2 s on each side of the 5 s wait.
    assert!(
        elapsed >= Duration::from_secs(4) && elapsed < Duration::from_secs(7),
        "{elapsed:?}"
    );
    tokio::time::sleep(Duration::from_millis(4_000)).await;
    assert_eq!(
        manage.tree_paths(),
        before,
        "the stop came before any entry"
    );
}

/// A lost Session ends the wait of a removal with its reason and exit
/// 1. The Target sees the end of the stream and stops before its next
/// entry.
///
/// Falsification: let the removal relay wait past the end of the
/// stream. The command then never ends, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rm_lost_session() {
    let manage = Manage::start().await;
    manage.tree(40);
    let before = manage.tree_paths();
    let guard = manage.slow_rm(Duration::from_millis(200));
    wait_until(STATE_BOUND, "two paths go", || {
        manage.tree_paths() <= before - 2
    })
    .await;
    {
        let daemon = manage.fixture.controllers[0].daemon();
        let mut table = daemon.sessions().lock().expect("the table lock must hold");
        *table = lptr_secure::session::SessionTable::new(daemon.identity().device_id().clone());
    }
    let output = ended_within(guard, Duration::from_secs(10)).await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert!(
        output
            .stderr
            .contains("the connection to the target point ended"),
        "the reason: {}",
        output.stderr
    );
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    let left = manage.tree_paths();
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    assert_eq!(manage.tree_paths(), left, "the Target removes nothing more");
    assert!(left > 1, "the rest stays: {left}");
}

/// A Ctrl-C after the last entry of the walk and before the answer
/// still stops the command. The Target here ends its walk first and
/// answers without `stopped`. The command reports the stop with the
/// count and exits 1, in text and in JSON.
///
/// Falsification: let the command ignore the stop that it sent. The
/// late answer then prints the plain removal line with exit 0, and the
/// test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rm_stop_after_the_last_entry() {
    let manage = Manage::start().await;
    let tree = manage.home().join("tree");
    let files = manage.fixture.target.daemon().files();
    // The answer waits 2 s after the walk, so the stop falls after
    // its last check.
    files.slow_removal_answer(Duration::from_millis(2_000));
    for json in [false, true] {
        let keep = manage.tree(3);
        let mut arguments = vec!["rm".to_string(), manage.remote("tree"), "-r".to_string()];
        if json {
            arguments.push("--json".to_string());
        }
        let borrowed: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let guard = manage.spawn_env(&[], &borrowed);
        wait_until(STATE_BOUND, "the tree goes", || !tree.exists()).await;
        signal(&guard, "-INT");
        let output = ended_within(guard, Duration::from_secs(10)).await;
        assert_eq!(output.code, 1, "json {json}: {}", output.stderr);
        if json {
            assert!(output.stderr.is_empty(), "{}", output.stderr);
            let document: serde_json::Value =
                serde_json::from_slice(&output.stdout).expect("one JSON document");
            assert_eq!(
                document,
                serde_json::json!({
                    "type": "removed",
                    "path": text(&tree),
                    "count": 5,
                    "stopped": true
                })
            );
        } else {
            assert!(output.stdout.is_empty(), "the count goes to stderr");
            assert_eq!(
                output.stderr.lines().collect::<Vec<_>>(),
                vec![format!(
                    "stopped the removal of {}: 5 path(s) removed, the rest stays",
                    text(&tree)
                )],
                "three files, the link, and the folder"
            );
        }
        assert_eq!(std::fs::read(&keep).expect("the file stays"), b"KEEP");
        std::fs::remove_dir_all(manage.home().join("outside")).expect("clean");
    }
}

/// A stopped removal with `--json` prints one document on stdout and
/// nothing on stderr, and exits 1. With the count the document holds
/// the path, the count, and `stopped`. Without a count in 5 s it holds
/// `stopped` and no count.
///
/// Falsification: print the text line without a count in JSON mode
/// too. The no-count case then has an empty stdout, and the test goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rm_json_stopped_forms() {
    let manage = Manage::start().await;
    let keep = manage.tree(40);
    let tree = manage.home().join("tree");
    let before = manage.tree_paths();
    let files = manage.fixture.target.daemon().files();
    files.slow_removal(Duration::from_millis(200));
    let guard = manage.spawn_env(&[], &["rm", &manage.remote("tree"), "-r", "--json"]);
    wait_until(STATE_BOUND, "three paths go", || {
        manage.tree_paths() <= before - 3
    })
    .await;
    signal(&guard, "-INT");
    let output = ended_within(guard, Duration::from_secs(10)).await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert!(output.stderr.is_empty(), "{}", output.stderr);
    let count = before - manage.tree_paths();
    let document: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("one JSON document");
    assert_eq!(
        document,
        serde_json::json!({
            "type": "removed",
            "path": text(&tree),
            "count": count,
            "stopped": true
        })
    );
    assert_eq!(std::fs::read(&keep).expect("the file stays"), b"KEEP");

    // The first entry check holds the walk for 9 s: no count in 5 s.
    let left = manage.tree_paths();
    files.slow_removal(Duration::from_millis(9_000));
    let guard = manage.spawn_env(&[], &["rm", &manage.remote("tree"), "-r", "--json"]);
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    signal(&guard, "-INT");
    let output = ended_within(guard, Duration::from_secs(20)).await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert!(output.stderr.is_empty(), "{}", output.stderr);
    let document: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("one JSON document");
    assert_eq!(
        document,
        serde_json::json!({"type": "removed", "stopped": true})
    );
    tokio::time::sleep(Duration::from_millis(4_000)).await;
    assert_eq!(manage.tree_paths(), left, "no path went");
}

/// A tree under a parent folder with write and search permission but no
/// read permission goes, as with `rm -rf`. The walk never opens that
/// parent for reading.
///
/// Falsification: let the walk open the parent of the root for
/// reading. The removal then fails with `permission_denied` on the
/// parent, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rm_under_a_parent_without_read() {
    let manage = Manage::start().await;
    let dropbox = manage.home().join("dropbox");
    let tree = dropbox.join("tree");
    std::fs::create_dir_all(tree.join("sub")).expect("mkdir");
    std::fs::write(tree.join("a"), b"A").expect("write");
    std::fs::write(tree.join("sub/b"), b"B").expect("write");
    std::fs::set_permissions(&dropbox, std::fs::Permissions::from_mode(0o300)).expect("chmod");
    let output = manage
        .file(&["rm", &manage.remote("dropbox/tree"), "-r"])
        .await;
    let gone = !tree.exists();
    std::fs::set_permissions(&dropbox, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(
        output.lines(),
        vec![format!("removed {}: 4 path(s) in total", text(&tree))],
        "two files, one folder, and the root"
    );
    assert!(gone, "the tree is gone");
}

/// An entry that appears in a folder after the walk read its last entry
/// goes in one more pass. The removal ends with the count and exit 0.
///
/// Falsification: let the walk give a folder no second pass. The late
/// entry then makes the end of the folder fail with `not_empty`, and
/// the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rm_takes_a_late_entry_in_a_second_pass() {
    let manage = Manage::start().await;
    let tree = manage.home().join("tree");
    std::fs::create_dir(&tree).expect("mkdir");
    for index in 0..3 {
        std::fs::write(tree.join(format!("f{index}")), b"x").expect("write");
    }
    // The walk waits 800 ms at the end of the folder, before its
    // removal. The late entry comes in that time.
    let guard = manage.slow_rm(Duration::from_millis(800));
    wait_until(STATE_BOUND, "the three files go", || {
        std::fs::read_dir(&tree).is_ok_and(|entries| entries.count() == 0)
    })
    .await;
    std::fs::write(tree.join("late"), b"late").expect("write");
    let output = ended_within(guard, Duration::from_secs(30)).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(
        output.lines(),
        vec![format!("removed {}: 5 path(s) in total", text(&tree))],
        "three files, the late file, and the folder"
    );
    assert!(!tree.exists(), "the tree is gone");
}

/// A folder that becomes a link while the walk waits for it goes as a
/// link. The walk never enters the folder behind the link.
///
/// Falsification: let the open of a child folder fail on a link in
/// place of a removal of the link. The removal then ends with an error,
/// and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rm_takes_a_folder_that_became_a_link_as_a_link() {
    let manage = Manage::start().await;
    let home = manage.home();
    let tree = home.join("tree");
    let outside = home.join("outside");
    let trash = home.join("trash");
    std::fs::create_dir_all(outside.join("more")).expect("mkdir");
    std::fs::create_dir(&trash).expect("mkdir");
    std::fs::write(outside.join("keep"), b"KEEP").expect("write");
    std::fs::write(outside.join("more/keep2"), b"KEEP2").expect("write");
    for folder in ["a", "b", "c"] {
        std::fs::create_dir_all(tree.join(folder)).expect("mkdir");
        for index in 0..8 {
            std::fs::write(tree.join(folder).join(format!("f{index}")), b"x").expect("write");
        }
    }
    let guard = manage.slow_rm(Duration::from_millis(250));
    let entries =
        |folder: &str| std::fs::read_dir(tree.join(folder)).map_or(8, |entries| entries.count());
    wait_until(STATE_BOUND, "the walk is inside one folder", || {
        ["a", "b", "c"]
            .iter()
            .map(|folder| entries(folder))
            .sum::<usize>()
            < 24
    })
    .await;
    // Each folder that the walk did not enter yet becomes a link to the
    // outside folder.
    let mut replaced = Vec::new();
    for folder in ["a", "b", "c"] {
        if entries(folder) == 8 {
            std::fs::rename(tree.join(folder), trash.join(folder)).expect("move out");
            std::os::unix::fs::symlink(&outside, tree.join(folder)).expect("link");
            replaced.push(folder);
        }
    }
    let output = ended_within(guard, Duration::from_secs(60)).await;
    assert_eq!(replaced.len(), 2, "two folders wait: {replaced:?}");
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(
        output.lines(),
        vec![format!("removed {}: 12 path(s) in total", text(&tree))],
        "one folder with eight files, two links, and the root"
    );
    assert!(!tree.exists(), "the tree is gone");
    assert_eq!(std::fs::read(outside.join("keep")).expect("keep"), b"KEEP");
    assert_eq!(
        std::fs::read(outside.join("more/keep2")).expect("keep2"),
        b"KEEP2"
    );
    for folder in replaced {
        assert_eq!(
            std::fs::read_dir(trash.join(folder))
                .expect("moved")
                .count(),
            8,
            "the moved folder {folder} keeps its files"
        );
    }
}

/// A removal opens no folder deeper than 128 levels below its root. It
/// reports a deeper folder as skipped with `too_deep`, removes the rest,
/// and exits 1. The skipped folder and the folders above it stay.
///
/// Falsification: drop the depth check of the walk. The removal then
/// takes the whole tree with exit 0, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rm_skips_a_folder_deeper_than_the_bound() {
    let manage = Manage::start().await;
    let tree = manage.home().join("tree");
    let rel_chain = vec!["c"; 128].join("/");
    let chain = tree.join(&rel_chain);
    std::fs::create_dir_all(chain.join("deep")).expect("mkdir");
    std::fs::write(tree.join("a"), b"A").expect("write");
    std::fs::write(chain.join("x"), b"X").expect("write");
    std::fs::write(chain.join("deep/y"), b"Y").expect("write");

    let output = manage.file(&["rm", &manage.remote("tree"), "-r"]).await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert_eq!(
        output.stderr.lines().collect::<Vec<_>>(),
        vec![format!("skipped {rel_chain}/deep: too_deep")],
        "one skipped line"
    );
    assert_eq!(
        output.lines(),
        vec![format!("removed {}: 2 path(s) in total", text(&tree))],
        "the file at the root and the file beside the deep folder"
    );
    assert!(!tree.join("a").exists() && !chain.join("x").exists());
    assert_eq!(std::fs::read(chain.join("deep/y")).expect("stays"), b"Y");

    let output = manage
        .file(&["rm", &manage.remote("tree"), "-r", "--json"])
        .await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert!(output.stderr.is_empty(), "{}", output.stderr);
    let documents: Vec<serde_json::Value> = output
        .lines()
        .iter()
        .map(|line| serde_json::from_str(line).expect("one JSON line"))
        .collect();
    assert_eq!(
        documents,
        vec![
            serde_json::json!({
                "type": "skipped",
                "rel": format!("{rel_chain}/deep"),
                "reason": "too_deep"
            }),
            serde_json::json!({"type": "removed", "path": text(&tree), "count": 0}),
        ]
    );
    assert!(chain.join("deep/y").exists(), "the deep file stays");
}

/// A skipped folder whose path below the root passes 4096 bytes keeps
/// the start of its path in the report. The person sees the skipped
/// line, the count of the rest, and exit 1.
///
/// The chain has 129 levels of 40-byte names, so its path below the
/// root takes 5288 bytes. No call of the system takes a path that long.
/// The test therefore makes and reads the chain through descriptors,
/// one name per call. Each name holds two-byte characters, so the cut
/// at 4096 bytes falls inside a character.
///
/// Falsification: let the Target send the whole path. The report then
/// does not encode, the skipped line never prints, and the test goes
/// RED. Let the Target remove the skipped folder. The walk down the
/// chain then misses its last level, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rm_skips_a_folder_with_a_long_path() {
    use common::deep::Folder;
    let manage = Manage::start().await;
    let tree = manage.home().join("tree");
    let name = "\u{e9}".repeat(20);
    std::fs::create_dir(&tree).expect("mkdir");
    Folder::open(&tree)
        .make_chain(std::iter::repeat_n(name.as_str(), 129))
        .write("leaf", b"L");
    for index in 0..5 {
        std::fs::write(tree.join(format!("top{index}")), b"T").expect("write");
    }
    let rel = vec![name.as_str(); 129].join("/");
    assert_eq!(rel.len(), 5288);
    // Byte 4096 is the second byte of a character, so the cut keeps
    // 4095 bytes.
    assert!(!rel.is_char_boundary(4096) && rel.is_char_boundary(4095));

    let output = manage.file(&["rm", &manage.remote("tree"), "-r"]).await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert_eq!(
        output.stderr.lines().collect::<Vec<_>>(),
        vec![format!("skipped {}: too_deep", &rel[..4095])],
        "one skipped line with the start of the path"
    );
    assert_eq!(
        output.lines(),
        vec![format!("removed {}: 5 path(s) in total", text(&tree))],
        "the five files at the root"
    );
    assert!((0..5).all(|index| !tree.join(format!("top{index}")).exists()));
    // The chain stays: each of its 129 folders opens below its parent,
    // and the last one still holds the leaf.
    let mut folder = Folder::open(&tree);
    for level in 1..=129 {
        folder = folder
            .child(&name)
            .unwrap_or_else(|error| panic!("level {level} of the chain stays: {error}"));
    }
    assert_eq!(folder.read("leaf").expect("the leaf stays"), b"L");
}

/// A dry run of a tree whose one file has a path over 4096 bytes still
/// gives its plan. `more` counts the long path, and every other path of
/// the tree is listed once. Nothing changes.
///
/// The walk of a removal opens each folder below its parent. The long
/// path thus exists for it on every host.
///
/// Falsification: let the plan list the long path. The plan then does
/// not encode, the dry run ends with the lost connection, and the test
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dry_run_counts_a_long_path_in_more() {
    use common::deep::LongTree;
    let manage = Manage::start().await;
    let tree = manage.home().join("tree");
    let long = LongTree::make(&tree);
    assert!(text(&tree.join(long.long_rel())).len() > 4096);

    let output = manage
        .file(&["rm", &manage.remote("tree"), "-r", "--dry-run"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert!(output.stderr.is_empty(), "{}", output.stderr);
    let mut lines = output.lines();
    assert_eq!(
        lines.last().map(String::as_str),
        Some("and 1 more path(s)"),
        "the plan ends with the count of the long path"
    );
    lines.sort();
    let mut expected: Vec<String> = ["", "/a_top", "/zz_after"]
        .iter()
        .map(|rest| format!("would remove {}{rest}", text(&tree)))
        .collect();
    expected.extend(
        (1..=long.levels)
            .map(|count| format!("would remove {}", text(&tree.join(long.chain(count))))),
    );
    expected.push("and 1 more path(s)".to_string());
    expected.sort();
    assert_eq!(
        lines, expected,
        "each short path once, and the long one in more"
    );
    let last = long.descend(&tree, long.levels).expect("the chain stays");
    assert_eq!(last.read(&long.long).expect("the long file stays"), b"LONG");
    assert!(tree.join("a_top").exists() && tree.join("zz_after").exists());
}
