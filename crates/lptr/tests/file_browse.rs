//! Command-line tests of `lptr file ls` and `lptr file stat`.
//!
//! One Target and one Controller run inside the test process, over the
//! loopback address. The Target serves the files of a fixture home in a
//! temporary folder on the local disk. Every command runs with `TZ=UTC`,
//! so the local time of the table is known. No case advertises or browses
//! on the local network.

mod common;

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use common::services::{Fixture, Guard, Output, Service, wait_for_output};

/// The bound of a refusal of the gate, as the case states it.
const REFUSAL_BOUND: Duration = Duration::from_secs(5);

/// 2026-01-02 03:04:05 UTC, a fixed modification time.
const FIXED_TIME: u64 = 1_767_323_045;

/// One Target with a fixture home and one Controller.
struct Browse {
    /// The Target and the Controller.
    fixture: Fixture,
    /// The folder that holds the home and the paths outside it.
    root: tempfile::TempDir,
}

impl Browse {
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

    /// Run one `file` command of the Controller with `TZ=UTC`.
    async fn file(&self, arguments: &[&str]) -> Output {
        run_file(self.fixture.controllers[0].dir(), arguments).await
    }
}

/// Run one `file` command against a data directory with `TZ=UTC`.
async fn run_file(dir: &Path, arguments: &[&str]) -> Output {
    let mut command = Fixture::command(dir, "C");
    command
        .env("TZ", "UTC")
        .env_remove("LPTR_POINT")
        .arg("file")
        .args(arguments);
    wait_for_output(Guard::new(
        command.spawn().expect("the lptr binary must start"),
    ))
    .await
}

/// Set the modification time of a path to a number of seconds.
fn set_time(path: &Path, secs: u64) {
    let file = std::fs::File::open(path).expect("the path must open");
    file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
        .expect("the time must apply");
}

/// Write a file with its content and a fixed modification time.
fn write_file(path: &Path, content: &[u8], secs: u64) {
    std::fs::write(path, content).expect("the file must be written");
    set_time(path, secs);
}

/// The rows of a table: the lines after the header.
fn rows(output: &Output) -> Vec<Vec<String>> {
    output
        .lines()
        .iter()
        .skip(1)
        .map(|line| line.split_whitespace().map(str::to_string).collect())
        .collect()
}

/// The names of a table, in the order of its rows.
fn names(output: &Output) -> Vec<String> {
    rows(output).into_iter().map(|row| row[0].clone()).collect()
}

/// The JSON document of one output.
fn json(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).expect("stdout must be one JSON document")
}

/// The text of a path for a comparison with the output.
fn text(path: &Path) -> String {
    path.to_str()
        .expect("the fixture path is UTF-8")
        .to_string()
}

/// `file ls <point>:~` and `file ls <point>:` both list the home: the
/// two folders first, then the three files. Each row shows the name,
/// the kind, the size, and the modification time, and both exit 0.
///
/// Falsification: drop the folder group from `sort_entries`. The file
/// `a.txt` then comes before the folder `music`, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ls_lists_the_home_folders_first() {
    let browse = Browse::start().await;
    let home = browse.home();
    for folder in ["docs", "music"] {
        std::fs::create_dir(home.join(folder)).expect("mkdir");
        set_time(&home.join(folder), FIXED_TIME);
    }
    write_file(&home.join("a.txt"), b"abc", FIXED_TIME);
    write_file(&home.join("b.txt"), b"hello", FIXED_TIME + 60);
    write_file(&home.join("c.txt"), b"", FIXED_TIME + 120);

    let tilde = browse.file(&["ls", &browse.remote("~")]).await;
    let empty = browse.file(&["ls", &browse.remote("")]).await;
    for output in [&tilde, &empty] {
        assert_eq!(output.code, 0, "ls exits 0: {}", output.stderr);
        assert!(output.stderr.is_empty(), "no stderr: {}", output.stderr);
        assert_eq!(
            output.lines()[0].split_whitespace().collect::<Vec<_>>(),
            ["NAME", "KIND", "SIZE", "MODIFIED"],
            "the header names the four columns"
        );
        // A folder size depends on the file system, so a folder row
        // only needs a number there.
        let expected = [
            ("docs", "folder", None, "03:04"),
            ("music", "folder", None, "03:04"),
            ("a.txt", "file", Some("3"), "03:04"),
            ("b.txt", "file", Some("5"), "03:05"),
            ("c.txt", "file", Some("0"), "03:06"),
        ];
        let table = rows(output);
        assert_eq!(table.len(), expected.len(), "five rows: {table:?}");
        for (row, (name, kind, size, time)) in table.iter().zip(expected) {
            assert_eq!(row.len(), 5, "name, kind, size, date, and time: {row:?}");
            assert_eq!(row[0], name, "the folders come first, then by name");
            assert_eq!(row[1], kind);
            match size {
                Some(size) => assert_eq!(row[2], size, "the size of {name}"),
                None => assert!(row[2].parse::<u64>().is_ok(), "a size for {name}"),
            }
            assert_eq!(row[3], "2026-01-02", "the date of {name}");
            assert_eq!(row[4], time, "the time of {name}");
        }
    }
    assert_eq!(
        tilde.stdout, empty.stdout,
        "`~` and the empty path list the same home"
    );
    let listed = browse.file(&["ls", &browse.remote(""), "--json"]).await;
    assert_eq!(
        json(&listed)["path"],
        text(&home),
        "the listing names the home"
    );
}

/// Each sort key orders the rows with the folders first. `--reverse`
/// flips the order inside each group, and a tie orders by name.
///
/// Falsification: compare the names with case in `compare_names`. The
/// name order then puts `Beta` before `alpha`, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sort_keys_and_reverse() {
    let browse = Browse::start().await;
    let home = browse.home();
    std::fs::create_dir(home.join("alpha")).expect("mkdir");
    set_time(&home.join("alpha"), FIXED_TIME + 500);
    std::fs::create_dir(home.join("Beta")).expect("mkdir");
    set_time(&home.join("Beta"), FIXED_TIME + 100);
    write_file(&home.join("c.txt"), &[b'c'; 30], FIXED_TIME + 200);
    write_file(&home.join("D.txt"), &[b'd'; 10], FIXED_TIME + 300);
    write_file(&home.join("e.txt"), &[b'e'; 10], FIXED_TIME + 300);
    std::os::unix::fs::symlink("c.txt", home.join("f")).expect("the link must exist");
    let socket =
        std::os::unix::net::UnixListener::bind(home.join("g.sock")).expect("the socket must bind");
    drop(socket);

    let cases: [(&str, bool, [&str; 7]); 8] = [
        (
            "name",
            false,
            ["alpha", "Beta", "c.txt", "D.txt", "e.txt", "f", "g.sock"],
        ),
        (
            "name",
            true,
            ["Beta", "alpha", "g.sock", "f", "e.txt", "D.txt", "c.txt"],
        ),
        (
            "size",
            false,
            ["alpha", "Beta", "g.sock", "f", "D.txt", "e.txt", "c.txt"],
        ),
        (
            "size",
            true,
            ["Beta", "alpha", "c.txt", "e.txt", "D.txt", "f", "g.sock"],
        ),
        (
            "modified",
            false,
            ["Beta", "alpha", "c.txt", "D.txt", "e.txt", "f", "g.sock"],
        ),
        (
            "modified",
            true,
            ["alpha", "Beta", "g.sock", "f", "e.txt", "D.txt", "c.txt"],
        ),
        (
            "kind",
            false,
            ["alpha", "Beta", "c.txt", "D.txt", "e.txt", "f", "g.sock"],
        ),
        (
            "kind",
            true,
            ["Beta", "alpha", "g.sock", "f", "e.txt", "D.txt", "c.txt"],
        ),
    ];
    for (key, reverse, expected) in cases {
        let remote = browse.remote("~");
        let mut arguments = vec!["ls", remote.as_str(), "--sort", key];
        if reverse {
            arguments.push("--reverse");
        }
        let output = browse.file(&arguments).await;
        assert_eq!(output.code, 0, "{key} {reverse}: {}", output.stderr);
        assert_eq!(names(&output), expected, "--sort {key}, reverse {reverse}");
    }
}

/// Without `--all` no dot name shows, with `--all` both show, and the
/// JSON carries `hidden: true` on both in either run.
///
/// Falsification: drop the hidden filter from `ls_table`. The dot names
/// then show without `--all`, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hidden_entries() {
    let browse = Browse::start().await;
    let home = browse.home();
    write_file(&home.join(".hidden"), b"x", FIXED_TIME);
    write_file(&home.join(".a.txt.0011aabb.lptr-part"), b"x", FIXED_TIME);
    write_file(&home.join("visible"), b"x", FIXED_TIME);
    let remote = browse.remote("");

    let plain = browse.file(&["ls", &remote]).await;
    assert_eq!(plain.code, 0, "{}", plain.stderr);
    assert_eq!(
        names(&plain),
        ["visible"],
        "no dot name shows without --all"
    );

    let all = browse.file(&["ls", &remote, "--all"]).await;
    assert_eq!(all.code, 0, "{}", all.stderr);
    assert_eq!(
        names(&all),
        [".a.txt.0011aabb.lptr-part", ".hidden", "visible"],
        "the dot names show with --all"
    );

    for arguments in [
        vec!["ls", &remote, "--json"],
        vec!["ls", &remote, "--json", "--all"],
    ] {
        let output = browse.file(&arguments).await;
        assert_eq!(output.code, 0, "{}", output.stderr);
        let document = json(&output);
        let entries = document["entries"].as_array().expect("the entries list");
        let hidden: BTreeSet<&str> = entries
            .iter()
            .filter(|entry| entry["hidden"] == true)
            .filter_map(|entry| entry["name"].as_str())
            .collect();
        assert_eq!(
            hidden,
            BTreeSet::from([".a.txt.0011aabb.lptr-part", ".hidden"]),
            "the JSON of {arguments:?} carries both dot names as hidden"
        );
        let shown: Vec<&serde_json::Value> = entries
            .iter()
            .filter(|entry| entry["name"] == "visible")
            .collect();
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0]["hidden"], false);
    }
}

/// A link and a dangling link list and stat as links with the target
/// text as written. Nothing follows them.
///
/// Falsification: read the stat entry with `fs::metadata`. The link to
/// the folder then reports the kind `folder`, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_shows_target() {
    let browse = Browse::start().await;
    let home = browse.home();
    std::fs::create_dir(browse.root.path().join("elsewhere")).expect("mkdir");
    std::os::unix::fs::symlink("../elsewhere", home.join("l")).expect("link");
    std::os::unix::fs::symlink("missing-target", home.join("dangling")).expect("link");

    let listed = browse.file(&["ls", &browse.remote("")]).await;
    assert_eq!(listed.code, 0, "{}", listed.stderr);
    let table = rows(&listed);
    assert_eq!(table[0][..4], ["dangling", "->", "missing-target", "link"]);
    assert_eq!(table[1][..4], ["l", "->", "../elsewhere", "link"]);
    assert_eq!(table[1][4], "12", "the size is the length of the link text");

    for (name, target) in [("l", "../elsewhere"), ("dangling", "missing-target")] {
        let stat = browse.file(&["stat", &browse.remote(name)]).await;
        assert_eq!(stat.code, 0, "{}", stat.stderr);
        let lines = stat.lines();
        assert!(lines.contains(&"Kind:  link".to_string()), "{lines:?}");
        assert!(
            lines.contains(&format!("Link target:  {target}")),
            "{lines:?}"
        );
        assert!(
            !lines.iter().any(|line| line.starts_with("Items:")),
            "no follow into the folder: {lines:?}"
        );

        let stat = browse.file(&["stat", &browse.remote(name), "--json"]).await;
        let document = json(&stat);
        assert_eq!(document["kind"], "link");
        assert_eq!(document["target"], target);
        assert_eq!(document["size"], target.len());
        assert!(document.get("children").is_none(), "a link has no children");
    }
}

/// A folder of 20 000 entries with 100-character names arrives whole:
/// no duplicate, no gap. The Target sent `dir_entries_more` messages.
///
/// Falsification: let the stream task stop after the first part. The
/// listing then holds a few hundred entries, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn long_listing_splits() {
    let browse = Browse::start().await;
    let many = browse.home().join("many");
    std::fs::create_dir(&many).expect("mkdir");
    let count = 20_000;
    let expected: BTreeSet<String> = (0..count)
        .map(|index| format!("{index:05}{}", "n".repeat(95)))
        .collect();
    for name in &expected {
        std::fs::File::create(many.join(name)).expect("the file must exist");
    }

    let output = browse.file(&["ls", &browse.remote("many"), "--json"]).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    let document = json(&output);
    let entries = document["entries"].as_array().expect("the entries list");
    assert_eq!(entries.len(), count, "every entry arrives once");
    let listed: BTreeSet<String> = entries
        .iter()
        .map(|entry| entry["name"].as_str().expect("a UTF-8 name").to_string())
        .collect();
    assert_eq!(listed, expected, "no duplicate and no gap");
    assert!(
        browse.fixture.target.daemon().files().more_parts_sent() > 0,
        "the wire carried dir_entries_more messages"
    );
}

/// The real `file ls` of 20 000 entries goes into the real `head -c 1`.
/// The table passes the pipe buffer, so `head` closes the pipe during
/// the output. `lptr` ends with exactly exit 0 and no text on stderr.
///
/// Falsification: print the table with `print!` in `run_ls`. The write
/// to the closed pipe then panics with exit 101, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ls_closed_pipe() {
    use std::io::Read;
    let browse = Browse::start().await;
    let many = browse.home().join("many");
    std::fs::create_dir(&many).expect("mkdir");
    for index in 0..20_000 {
        let name = format!("{index:05}-{}", "n".repeat(120));
        std::fs::File::create(many.join(name)).expect("the file must exist");
    }
    let mut command = Fixture::command(browse.fixture.controllers[0].dir(), "C");
    let mut lptr = command
        .env_remove("LPTR_POINT")
        .args(["file", "ls", &browse.remote("many")])
        .spawn()
        .expect("the lptr binary must start");
    let stdout = lptr.stdout.take().expect("stdout is piped");
    let mut stderr = lptr.stderr.take().expect("stderr is piped");
    let mut guard = Guard::new(lptr);
    let head = std::process::Command::new("head")
        .args(["-c", "1"])
        .stdin(std::process::Stdio::from(stdout))
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("head must start");
    let printed = tokio::task::spawn_blocking(move || head.wait_with_output())
        .await
        .expect("the reader must not panic")
        .expect("head must end");
    assert_eq!(printed.stdout.len(), 1, "head prints one byte");
    let start = Instant::now();
    let code = loop {
        if let Some(code) = guard.try_code() {
            break code;
        }
        assert!(start.elapsed() < Duration::from_secs(60), "lptr ends");
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let mut text = String::new();
    stderr.read_to_string(&mut text).expect("stderr must read");
    assert_eq!(code, 0, "a closed pipe ends with exit 0: {text}");
    assert!(text.is_empty(), "no text on stderr: {text}");
}

/// `file stat` of a file shows the kind, the size, the mode, the time,
/// and the absolute path. A folder of 7 children adds the count. The
/// JSON holds the same fields with an RFC 3339 UTC time.
///
/// Falsification: drop the child count from `fs::stat`. The folder then
/// shows no `Items` line, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stat_file_and_folder() {
    let browse = Browse::start().await;
    let home = browse.home();
    write_file(&home.join("a.txt"), b"hello", FIXED_TIME);
    std::fs::set_permissions(home.join("a.txt"), std::fs::Permissions::from_mode(0o640))
        .expect("chmod");
    let seven = home.join("seven");
    std::fs::create_dir(&seven).expect("mkdir");
    for index in 0..7 {
        std::fs::write(seven.join(format!("child-{index}")), b"").expect("write");
    }
    set_time(&seven, FIXED_TIME);

    let file = browse.file(&["stat", &browse.remote("a.txt")]).await;
    assert_eq!(file.code, 0, "{}", file.stderr);
    assert_eq!(
        file.lines(),
        [
            format!("Path:  {}", text(&home.join("a.txt"))),
            "Kind:  file".to_string(),
            "Size:  5".to_string(),
            "Mode:  0640".to_string(),
            "Modified:  2026-01-02 03:04".to_string(),
        ]
    );

    let folder = browse.file(&["stat", &browse.remote("seven")]).await;
    assert_eq!(folder.code, 0, "{}", folder.stderr);
    let lines = folder.lines();
    assert_eq!(lines[0], format!("Path:  {}", text(&seven)));
    assert_eq!(lines[1], "Kind:  folder");
    assert_eq!(lines.last().map(String::as_str), Some("Items:  7"));

    let document = json(
        &browse
            .file(&["stat", &browse.remote("a.txt"), "--json"])
            .await,
    );
    assert_eq!(document["path"], text(&home.join("a.txt")));
    assert_eq!(document["kind"], "file");
    assert_eq!(document["size"], 5);
    assert_eq!(document["mode"], 0o640);
    assert_eq!(document["mtime"], "2026-01-02T03:04:05Z");
    assert_eq!(document["hidden"], false);
    assert!(document.get("children").is_none());

    let document = json(
        &browse
            .file(&["stat", &browse.remote("seven"), "--json"])
            .await,
    );
    assert_eq!(document["path"], text(&seven));
    assert_eq!(document["kind"], "folder");
    assert_eq!(document["children"], 7);
    assert_eq!(document["mtime"], "2026-01-02T03:04:05Z");
    assert_eq!(document["hidden"], false);
    let seven_meta = std::fs::metadata(&seven).expect("the folder stat");
    assert_eq!(document["mode"], seven_meta.permissions().mode() & 0o7777);
    assert_eq!(document["size"], seven_meta.len());
}

/// A relative path and `~/` resolve to the same absolute path under the
/// home. The empty path is the home. `~kimi/...` is no expansion, so
/// it is `not_found`.
///
/// Falsification: expand `~kimi` to the home in `fs::resolve`. The last
/// stat then finds the folder, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn path_resolution() {
    let browse = Browse::start().await;
    let home = browse.home();
    std::fs::create_dir(home.join("docs")).expect("mkdir");
    write_file(&home.join("docs").join("a.txt"), b"a", FIXED_TIME);
    let expected = text(&home.join("docs").join("a.txt"));

    for path in ["docs/a.txt", "~/docs/a.txt"] {
        let output = browse.file(&["stat", &browse.remote(path), "--json"]).await;
        assert_eq!(output.code, 0, "{path}: {}", output.stderr);
        assert_eq!(
            json(&output)["path"],
            expected,
            "{path} resolves under the home"
        );
    }
    let output = browse.file(&["stat", &browse.remote(""), "--json"]).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(
        json(&output)["path"],
        text(&home),
        "the empty path is the home"
    );

    let output = browse.file(&["stat", &browse.remote("~kimi/docs")]).await;
    assert_eq!(output.code, 1, "~user is not found");
    assert!(output.stdout.is_empty());
    assert!(
        output.stderr.contains(&format!(
            "{} does not exist",
            text(&home.join("~kimi").join("docs"))
        )),
        "the error is not_found and names the path: {}",
        output.stderr
    );
}

/// A folder with mode 000 gives `permission_denied` with its path and
/// exit 1. On macOS the test also lists `~/Documents` of the user.
/// Without a grant that gives `protected_folder` with the folder and
/// the System Settings path. With a grant it lists the folder. The test
/// prints which one it saw.
///
/// Falsification: map `EACCES` to `io_error` in `fs::error_code`. The
/// line then names the error number, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn denied_paths() {
    let browse = Browse::start().await;
    let locked = browse.home().join("locked");
    std::fs::create_dir(&locked).expect("mkdir");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    // A process with the override capability reads the folder anyway.
    let readable = std::fs::read_dir(&locked).is_ok();

    let output = browse.file(&["ls", &browse.remote("locked")]).await;
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    if cfg!(target_os = "macos") {
        protected_documents(&browse).await;
    }
    if readable {
        eprintln!("the test user reads a mode 000 folder; the denial cannot occur");
        assert_eq!(output.code, 0);
        return;
    }
    assert_eq!(output.code, 1, "a denied folder exits 1");
    assert!(output.stdout.is_empty());
    assert!(
        output
            .stderr
            .contains(&format!("permission denied: {}", text(&locked))),
        "the error names the path: {}",
        output.stderr
    );
}

/// List the Documents folder of the user on macOS.
///
/// The Service of the test runs in the test process, so the grants of
/// the terminal app apply. Without a grant the list fails with exit 1,
/// `protected_folder`, the folder, and the System Settings path. With a
/// grant it lists the folder, and the test records that.
async fn protected_documents(browse: &Browse) {
    let documents = dirs::home_dir()
        .expect("the user has a home")
        .join("Documents");
    // A temporary home of a test host has no Documents folder. The
    // Service answers "does not exist" before the protection check, so
    // the test makes the folder. A real account already has it.
    std::fs::create_dir_all(&documents).expect("the Documents folder must exist");
    let output = browse
        .file(&["ls", &browse.remote(&text(&documents))])
        .await;
    if output.code == 0 {
        eprintln!("the grant exists: {} lists", text(&documents));
        return;
    }
    assert_eq!(output.code, 1, "a protected folder exits 1");
    assert!(
        output
            .stderr
            .contains(&format!("macOS protects {}", text(&documents))),
        "the line names the folder: {}",
        output.stderr
    );
    assert!(
        output
            .stderr
            .contains("System Settings > Privacy & Security > Files and Folders"),
        "the line names the System Settings path: {}",
        output.stderr
    );
}

/// A Controller without a grant gets `no_grant`. A Target without the
/// files provider gives `no_provider`. Both exit 1 within 5 s.
///
/// Falsification: let the stream gate admit a files stream without a
/// grant. The first command then lists the home, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gate_errors() {
    let browse = Browse::start().await;
    let target = &browse.fixture.target;

    // A second Point that the Target knows and controls, but that holds
    // no grant on the Target. The handshake admits it, and the stream
    // gate refuses its files stream.
    let mut outsider = Service::start();
    outsider.seed_record(target, false, true, "target");
    target.seed_record(&outsider, false, true, "outsider");
    outsider.seed_discovery(target);
    outsider.serve_ipc();

    let started = Instant::now();
    let output = run_file(outsider.dir(), &["ls", &browse.remote("")]).await;
    assert!(started.elapsed() < REFUSAL_BOUND, "no_grant within 5 s");
    assert_eq!(output.code, 1, "no_grant exits 1");
    assert!(
        output.stderr.contains("no grant exists for that point"),
        "the line of no_grant: {}",
        output.stderr
    );

    target
        .daemon()
        .providers()
        .lock()
        .expect("the registry lock must hold")
        .remove(lptr_daemon::Capability::Files);
    let started = Instant::now();
    let output = browse.file(&["ls", &browse.remote("")]).await;
    assert!(started.elapsed() < REFUSAL_BOUND, "no_provider within 5 s");
    assert_eq!(output.code, 1, "no_provider exits 1");
    assert!(
        output.stderr.contains("the target point serves no files"),
        "the line of no_provider: {}",
        output.stderr
    );
}

/// A name that is not valid UTF-8 travels as bytes.
///
/// The folder `raw` of the home holds the file `bad<0xff>name`. `file
/// ls` prints the name with the escape `\xff`. `file ls --json` keeps
/// that escaped text under `name` and adds the bytes under
/// `name_bytes`. `file get -r` of the folder writes a local file whose
/// name holds the same bytes, with the same content. The command line
/// takes no name that is not UTF-8, so the get names the folder.
///
/// Falsification: print the name with a lossy conversion in
/// `visible_bytes`. The byte 0xff then prints as U+FFFD, and the test
/// goes RED. Leave out the bytes in `put_bytes`. The JSON then has no
/// `name_bytes`, and the test goes RED. Give the tree writer of `file
/// get` a lossy name. The local name then differs, and the test goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "the file system of macOS refuses a name that is not UTF-8"
)]
async fn non_utf8_name() {
    use std::os::unix::ffi::OsStrExt;
    let browse = Browse::start().await;
    let name: &[u8] = b"bad\xffname";
    let folder = browse.home().join("raw");
    std::fs::create_dir(&folder).expect("mkdir");
    write_file(
        &folder.join(std::ffi::OsStr::from_bytes(name)),
        b"raw bytes",
        FIXED_TIME,
    );

    let output = browse.file(&["ls", &browse.remote("raw")]).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(
        names(&output),
        vec![r"bad\xffname".to_string()],
        "the text output shows the escape"
    );

    let output = browse.file(&["ls", &browse.remote("raw"), "--json"]).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    let entry = &json(&output)["entries"][0];
    assert_eq!(entry["name"], r"bad\xffname", "the escaped text: {entry}");
    assert_eq!(
        entry["name_bytes"],
        serde_json::json!(name),
        "the JSON carries the bytes: {entry}"
    );

    let local = tempfile::TempDir::new().expect("the local folder must exist");
    let copy = local.path().join("copy");
    let output = browse
        .file(&[
            "get",
            &browse.remote("raw"),
            copy.to_str().expect("UTF-8"),
            "-r",
        ])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    let got: Vec<Vec<u8>> = std::fs::read_dir(&copy)
        .expect("the copy must exist")
        .map(|entry| entry.expect("an entry").file_name().as_bytes().to_vec())
        .collect();
    assert_eq!(
        got,
        vec![name.to_vec()],
        "the local name holds the same bytes"
    );
    assert_eq!(
        std::fs::read(copy.join(std::ffi::OsStr::from_bytes(name))).expect("read"),
        b"raw bytes"
    );
}

/// A remote path whose first part looks like a Point prefix follows the
/// scp rule.
///
/// The Controller has a stored default Point. The home of that Point
/// holds a folder `abcd:x` and a folder `abcd`. `file ls abcd:x` reads
/// `abcd` as a Point prefix. No linked Point matches it, so the command
/// fails with the line of a missing link and lists nothing. `file ls ./abcd:x` lists the folder `abcd:x` of
/// the default Point. `file ls abcd` lists the folder `abcd` of the
/// default Point.
///
/// Falsification: take the text before any colon as the Point in
/// `split_remote`. `./abcd:x` then names the Point `./abcd`, and the
/// test goes RED. Make a prefix need five characters. `abcd:x` then
/// lists the folder of the default Point, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prefix_like_segment() {
    use common::default_point::Points;
    let points = Points::start(&["office"]).await;
    let root = tempfile::TempDir::new().expect("the fixture root must exist");
    let home = root.path().join("home");
    std::fs::create_dir_all(home.join("abcd:x")).expect("mkdir");
    std::fs::create_dir_all(home.join("abcd")).expect("mkdir");
    write_file(&home.join("abcd:x").join("in-colon.txt"), b"c", FIXED_TIME);
    write_file(&home.join("abcd").join("in-plain.txt"), b"p", FIXED_TIME);
    points.targets[0].daemon().files().set_home(home);
    let output = points.run(&["point", "use", &points.prefix(0, 8)]).await;
    assert_eq!(output.code, 0, "point use must pass: {}", output.stderr);

    let output = points.run(&["file", "ls", "abcd:x"]).await;
    assert_eq!(output.code, 1, "abcd names a Point: {}", output.stderr);
    assert!(output.stdout.is_empty(), "nothing is listed");
    if points.full_id(0).to_ascii_lowercase().starts_with("abcd") {
        // The Device ID of the Target starts with the prefix. The path
        // `x` then does not exist on that Point.
        assert!(
            output.stderr.contains("does not exist"),
            "{}",
            output.stderr
        );
    } else {
        // The Service resolves the prefix, and no linked Point matches
        // it.
        assert!(
            output
                .stderr
                .contains("no link with the target point exists"),
            "the prefix matches no Point: {}",
            output.stderr
        );
    }

    let output = points.run(&["file", "ls", "./abcd:x"]).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(
        names(&output),
        vec!["in-colon.txt".to_string()],
        "./abcd:x is the folder of the default Point"
    );

    let output = points.run(&["file", "ls", "abcd"]).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(
        names(&output),
        vec!["in-plain.txt".to_string()],
        "abcd is the folder of the default Point"
    );
}
