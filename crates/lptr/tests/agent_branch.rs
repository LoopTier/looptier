//! Command-line cases of the branch step and of `file agent`.
//!
//! One Target and one Controller run inside the test process, with the
//! fake agents of `common::fake_agent`. Each case makes its git trees in
//! a temporary folder of its own. The test runs git with no global and
//! no system configuration, with a ceiling at that folder, and with a
//! fixed author. The Target finds a recording wrapper of the same git as
//! its whole search path, so the case reads every git call of the
//! Service. No case reaches a tree outside its temporary folder.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::fake_agent::{AgentBench as Bench, ControlClient, FakeType, Hup};
use common::log_sink::LogSink;
use common::services::Output;

/// The bound of one wait of a case.
const WAIT_BOUND: Duration = Duration::from_secs(20);

/// The bound of the end of a git call that passed its bound. The child
/// of the fake git sleeps much longer.
const STOP_BOUND: Duration = Duration::from_secs(5);

/// The Agent of every case.
const AGENT: &str = "codex-work";

/// The fixed author of every commit of a test tree.
const AUTHOR: [&str; 4] = [
    "-c",
    "user.name=LoopTier Test",
    "-c",
    "user.email=test@example.invalid",
];

/// The log filter that keeps the session start lines.
const LOG_FILTER: &str = "info,lptr_daemon=debug";

/// A wrapper of the real git that records each call. It runs git
/// without the global and the system configuration. The ceiling of git
/// is the temporary root of the case.
const RECORDING_GIT: &str = r#"#!/bin/sh
printf '%s\n' "$*" >> '@CALLS@'
GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_CEILING_DIRECTORIES='@ROOT@' exec '@GIT@' "$@"
"#;

/// A fake git with one call that hangs. It runs no real git.
///
/// The file `hang` names one git command. That call starts a child and
/// waits 300 s. It writes both process IDs to the file `pids`. The other
/// calls answer a clean tree on `main` with the branches `main` and
/// `work`.
const HANGING_GIT: &str = r#"#!/bin/sh
PATH=/usr/bin:/bin
here='@HERE@'
shift 2
if [ "$1" = "$(cat "$here/hang")" ]; then
  sleep 300 &
  echo $! >> "$here/pids"
  echo $$ >> "$here/pids"
  wait
  exit 0
fi
case "$1" in
  rev-parse) echo true ;;
  for-each-ref) printf 'main\nwork\n' ;;
  branch) echo main ;;
esac
exit 0
"#;

/// A fake git whose checkout waits for the case. It runs no real git.
///
/// The checkout call writes the file `waiting`. It then waits for the
/// file `go`, for 30 s at most. The other calls answer a clean tree on
/// `main` with the branches `main` and `work`.
const GATED_GIT: &str = r#"#!/bin/sh
PATH=/usr/bin:/bin
here='@HERE@'
shift 2
case "$1" in
  checkout)
    : > "$here/waiting"
    n=0
    while [ ! -e "$here/go" ] && [ "$n" -lt 600 ]; do
      sleep 0.05
      n=$((n + 1))
    done ;;
  rev-parse) echo true ;;
  for-each-ref) printf 'main\nwork\n' ;;
  branch) echo main ;;
esac
exit 0
"#;

/// The English catalog of the expected lines.
fn english() -> lptr::i18n::Catalog {
    lptr::i18n::Catalog::load(&["en".parse().expect("a tag")])
}

/// The text of a test path for a single-quoted shell word.
fn quoted(path: &Path) -> String {
    let text = path.display().to_string();
    assert!(!text.contains('\''), "the test path holds no quote: {text}");
    text
}

/// The real git of the search path of the test process.
fn real_git() -> PathBuf {
    let path_var = std::env::var_os("PATH").expect("the tests need a PATH");
    std::env::split_paths(&path_var)
        .map(|folder| folder.join("git"))
        .find(|candidate| candidate.is_file())
        .expect("the tests need git on the PATH")
}

/// Run the real git in `dir` with the test environment, and answer its
/// trimmed output. The call must pass.
fn git(root: &Path, dir: &Path, args: &[&str]) -> String {
    let output = std::process::Command::new(real_git())
        .arg("-C")
        .arg(dir)
        .args(AUTHOR)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CEILING_DIRECTORIES", root)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .output()
        .expect("git runs");
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// The current branch of a tree, as git reads it.
fn branch_of(root: &Path, dir: &Path) -> String {
    git(root, dir, &["branch", "--show-current"])
}

/// The git trees of one case and the git calls of its Target.
struct Trees {
    /// The temporary root: the ceiling of every git call.
    root: PathBuf,
    /// The call file of the recording wrapper.
    calls: PathBuf,
}

impl Trees {
    /// Make the root under the bench, and give the Target the recording
    /// wrapper as its whole search path.
    fn install(bench: &Bench) -> Self {
        let root = bench
            .folder("git")
            .canonicalize()
            .expect("the git root resolves");
        let bin = root.join("bin");
        std::fs::create_dir(&bin).expect("the wrapper folder");
        let calls = root.join("calls");
        let script = RECORDING_GIT
            .replace("@CALLS@", &quoted(&calls))
            .replace("@ROOT@", &quoted(&root))
            .replace("@GIT@", &quoted(&real_git()));
        let wrapper = bin.join("git");
        std::fs::write(&wrapper, script).expect("the wrapper writes");
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755))
            .expect("the wrapper mode");
        set_path(bench, &bin);
        Self { root, calls }
    }

    /// A tree with the branches `main` and `work`, one commit on each,
    /// and a clean tree on `main`.
    fn tree(&self, name: &str) -> PathBuf {
        let dir = self.root.join(name);
        std::fs::create_dir(&dir).expect("the tree folder");
        git(&self.root, &dir, &["init", "-q", "-b", "main"]);
        assert_eq!(
            PathBuf::from(git(&self.root, &dir, &["rev-parse", "--show-toplevel"])),
            dir,
            "the tree is its own toplevel"
        );
        std::fs::write(dir.join("a.txt"), "one\n").expect("a.txt");
        git(&self.root, &dir, &["add", "a.txt"]);
        git(&self.root, &dir, &["commit", "-q", "-m", "one"]);
        git(&self.root, &dir, &["checkout", "-q", "-b", "work"]);
        std::fs::write(dir.join("b.txt"), "two\n").expect("b.txt");
        git(&self.root, &dir, &["add", "b.txt"]);
        git(&self.root, &dir, &["commit", "-q", "-m", "two"]);
        git(&self.root, &dir, &["checkout", "-q", "main"]);
        assert_eq!(branch_of(&self.root, &dir), "main");
        dir
    }

    /// The git calls of the Target, one line per call, and a fresh file
    /// after the read.
    fn take_calls(&self) -> Vec<String> {
        let text = std::fs::read_to_string(&self.calls).unwrap_or_default();
        let _ = std::fs::remove_file(&self.calls);
        text.lines().map(str::to_string).collect()
    }
}

/// Give the Target one folder as its whole search path.
fn set_path(bench: &Bench, folder: &Path) {
    bench
        .fixture
        .target
        .daemon()
        .agent()
        .set_search(lptr_cap_agent::probe::SearchEnv {
            path_var: Some(folder.as_os_str().to_owned()),
            home: Some(bench.root.path().join("home")),
        });
}

/// Start one session of the Agent from the Controller with `-d`.
async fn new_in(bench: &Bench, cwd: &Path, extra: &[&str]) -> Output {
    let prefix = bench.prefix();
    let cwd = cwd.display().to_string();
    let mut args = vec![
        "agent", "session", "new", &prefix, "--agent", AGENT, "--cwd", &cwd,
    ];
    args.extend_from_slice(extra);
    args.push("-d");
    bench.on_controller(&args).await
}

/// One field of the human `show` of a session.
async fn shown_field(bench: &Bench, session: &str, label: &str) -> String {
    let prefix = bench.prefix();
    let shown = bench
        .on_controller(&["agent", "session", "show", &prefix, session])
        .await;
    assert_eq!(shown.code, 0, "{}", shown.stderr);
    let text = shown.stdout_text();
    text.lines()
        .find_map(|line| line.strip_prefix(&format!("{label}:")))
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|| panic!("the line {label}: {text}"))
}

/// The JSON of `show` of a session.
async fn shown_json(bench: &Bench, session: &str) -> serde_json::Value {
    let prefix = bench.prefix();
    let shown = bench
        .on_controller(&["agent", "session", "show", &prefix, session, "--json"])
        .await;
    assert_eq!(shown.code, 0, "{}", shown.stderr);
    serde_json::from_slice(&shown.stdout).expect("the show is JSON")
}

/// No session, no record, and no start of the fake agent.
async fn assert_nothing_started(bench: &Bench) {
    assert_eq!(bench.list_json().await["sessions"], serde_json::json!([]));
    assert!(
        !bench
            .fixture
            .target
            .dir()
            .join("agent-sessions.json")
            .exists(),
        "no record file"
    );
    assert!(
        bench.fakes.starts(AGENT).is_empty(),
        "the fixture never ran"
    );
}

/// Whether a process of this ID exists.
fn alive(pid: &str) -> bool {
    std::process::Command::new("kill")
        .args(["-0", pid])
        .stderr(std::process::Stdio::null())
        .status()
        .expect("kill runs")
        .success()
}

/// The process IDs of the hung call of a fake git folder, and a fresh
/// file after the read.
fn take_pids(bin: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(bin.join("pids")).unwrap_or_default();
    let _ = std::fs::remove_file(bin.join("pids"));
    text.lines().map(str::to_string).collect()
}

/// Whether every process of a hung call ends within [`STOP_BOUND`].
///
/// A process that is left gets SIGKILL here, so no case leaves one on
/// the host. The answer is then false.
fn hung_call_ended(pids: &[String]) -> bool {
    let gone = common::holders::wait_until(STOP_BOUND, || pids.iter().all(|pid| !alive(pid)));
    for pid in pids.iter().filter(|pid| alive(pid)) {
        let _ = std::process::Command::new("kill")
            .args(["-KILL", pid])
            .status();
    }
    gone
}

/// A start with `--branch work` checks the branch out, and a start
/// without `--branch` reads the current branch with no checkout.
///
/// The tree has the branches `main` and `work` and a clean `main`. The
/// first start reads `work` in git and in `show`. The Target ran the
/// five calls of the branch step in order. The second start reads
/// `work` in `show` too. Its one git call is the current branch read.
///
/// Falsification: drop the checkout call of the branch step. The tree
/// then stays on `main`, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_with_a_branch_checks_it_out() {
    let bench = Bench::start().await;
    bench.add(AGENT, FakeType::Codex, Hup::Default).await;
    let trees = Trees::install(&bench);
    let repo = trees.tree("repo");
    let prefix = format!("-C {}", repo.display());

    let first = new_in(&bench, &repo, &["--branch", "work", "--name", "b1"]).await;
    assert_eq!(first.code, 0, "{}", first.stderr);
    assert_eq!(first.stdout_text(), "b1\n");
    assert_eq!(branch_of(&trees.root, &repo), "work");
    assert!(repo.join("b.txt").exists(), "the work commit is out");
    assert_eq!(shown_field(&bench, "b1", "Branch").await, "work");
    assert_eq!(shown_json(&bench, "b1").await["branch"], "work");
    assert_eq!(
        trees.take_calls(),
        vec![
            format!("{prefix} rev-parse --is-inside-work-tree"),
            format!("{prefix} status --porcelain --untracked-files=no"),
            format!("{prefix} for-each-ref --format=%(refname:lstrip=2) refs/heads/"),
            format!("{prefix} branch --show-current"),
            format!("{prefix} checkout work"),
        ]
    );

    let second = new_in(&bench, &repo, &["--name", "b2"]).await;
    assert_eq!(second.code, 0, "{}", second.stderr);
    assert_eq!(shown_field(&bench, "b2", "Branch").await, "work");
    assert_eq!(
        trees.take_calls(),
        vec![format!("{prefix} branch --show-current")],
        "the start without a branch runs no checkout"
    );
    assert_eq!(branch_of(&trees.root, &repo), "work");
    assert!(bench.fakes.wait_ready(AGENT, 2, WAIT_BOUND), "both run");
}

/// A branch that does not exist lists the branches, and nothing starts.
///
/// The start exits 1 with the `branch_not_found` line, which lists `main`
/// and `work`. The tree stays on `main`. No session, no record, and no
/// fake agent exist.
///
/// Falsification: give no detail with `branch_not_found`. The line then
/// lists no branch, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_branch_lists_the_branches() {
    let bench = Bench::start().await;
    bench.add(AGENT, FakeType::Codex, Hup::Default).await;
    let trees = Trees::install(&bench);
    let repo = trees.tree("repo");

    let started = new_in(&bench, &repo, &["--branch", "nope"]).await;
    assert_eq!(started.code, 1, "{}", started.stderr);
    let line = english().get1("error-agent-branch-not-found", "detail", "main, work");
    assert!(started.stderr.contains(&line), "{}", started.stderr);
    assert_eq!(branch_of(&trees.root, &repo), "main");
    assert!(
        !trees
            .take_calls()
            .iter()
            .any(|call| call.contains(" checkout ")),
        "no checkout ran"
    );
    assert_nothing_started(&bench).await;
}

/// A tracked change refuses the checkout, and the tree stays as it was.
///
/// The copy has one changed tracked file. The start exits 1 with the
/// `tree_dirty` line. The status of git and the branch read as before,
/// and no checkout ran. Nothing starts.
///
/// Falsification: drop the status call of the branch step. The change
/// then reaches the checkout, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dirty_tree_refuses_the_checkout() {
    let bench = Bench::start().await;
    bench.add(AGENT, FakeType::Codex, Hup::Default).await;
    let trees = Trees::install(&bench);
    let dirty = trees.tree("dirty");
    std::fs::write(dirty.join("a.txt"), "changed\n").expect("a.txt");
    let before = git(&trees.root, &dirty, &["status", "--porcelain"]);
    assert_eq!(before, "M a.txt");

    let started = new_in(&bench, &dirty, &["--branch", "work"]).await;
    assert_eq!(started.code, 1, "{}", started.stderr);
    let line = english().get("error-agent-tree-dirty");
    assert!(started.stderr.contains(&line), "{}", started.stderr);
    assert_eq!(git(&trees.root, &dirty, &["status", "--porcelain"]), before);
    assert_eq!(branch_of(&trees.root, &dirty), "main");
    assert_eq!(
        std::fs::read_to_string(dirty.join("a.txt")).expect("a.txt"),
        "changed\n"
    );
    assert!(
        !trees
            .take_calls()
            .iter()
            .any(|call| call.contains(" checkout ")),
        "no checkout ran"
    );
    assert_nothing_started(&bench).await;
}

/// An untracked file does not block the checkout.
///
/// The copy has one untracked file and no tracked change. The start
/// exits 0, and the tree reads `work`. The untracked file stays.
///
/// Falsification: drop `--untracked-files=no` from the status call. The
/// untracked file then reads as a change, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_untracked_file_does_not_block_the_checkout() {
    let bench = Bench::start().await;
    bench.add(AGENT, FakeType::Codex, Hup::Default).await;
    let trees = Trees::install(&bench);
    let untracked = trees.tree("untracked");
    std::fs::write(untracked.join("new.txt"), "untracked\n").expect("new.txt");
    assert_eq!(
        git(&trees.root, &untracked, &["status", "--porcelain"]),
        "?? new.txt"
    );

    let started = new_in(&bench, &untracked, &["--branch", "work", "--name", "u1"]).await;
    assert_eq!(started.code, 0, "{}", started.stderr);
    assert_eq!(branch_of(&trees.root, &untracked), "work");
    assert!(
        untracked.join("new.txt").exists(),
        "the untracked file stays"
    );
    assert_eq!(shown_field(&bench, "u1", "Branch").await, "work");
}

/// A folder that is no git tree refuses a branch. A branch name that
/// starts with `-` runs no git call.
///
/// The plain folder has no `.git`, and the ceiling of the git calls is
/// its parent. The start exits 1 with the `not_a_git_tree` line, and
/// nothing starts. The second start names the branch `--orphan=evil` in
/// a real tree. It exits 1 with the `branch_not_found` line of such a
/// name. The Target ran no git call for it, and the tree is unchanged.
///
/// Falsification: let a failed `rev-parse` pass. The step then reads the
/// folder as a tree, the later calls fail, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_folder_refuses_a_branch() {
    let bench = Bench::start().await;
    bench.add(AGENT, FakeType::Codex, Hup::Default).await;
    let trees = Trees::install(&bench);
    let plain = trees.root.join("plain");
    std::fs::create_dir(&plain).expect("the plain folder");
    assert!(!plain.join(".git").exists());

    let started = new_in(&bench, &plain, &["--branch", "main"]).await;
    assert_eq!(started.code, 1, "{}", started.stderr);
    let line = english().get("error-agent-not-a-git-tree");
    assert!(started.stderr.contains(&line), "{}", started.stderr);
    assert_nothing_started(&bench).await;

    let repo = trees.tree("repo");
    let head = git(&trees.root, &repo, &["rev-parse", "HEAD"]);
    trees.take_calls();
    let option = new_in(&bench, &repo, &["--branch=--orphan=evil"]).await;
    assert_eq!(option.code, 1, "{}", option.stderr);
    let line = english().get("error-agent-branch-name");
    assert!(option.stderr.contains(&line), "{}", option.stderr);
    assert_eq!(
        lptr_ipc::agent_session_error_key_for(lptr_ipc::ERR_BRANCH_NOT_FOUND, None),
        Some("error-agent-branch-name"),
        "the line is the one of the code branch_not_found"
    );
    assert_eq!(
        trees.take_calls(),
        Vec::<String>::new(),
        "no git call ran for the name"
    );
    assert_eq!(branch_of(&trees.root, &repo), "main");
    assert_eq!(git(&trees.root, &repo, &["rev-parse", "HEAD"]), head);
    assert_eq!(git(&trees.root, &repo, &["status", "--porcelain"]), "");
    assert_nothing_started(&bench).await;
}

/// A Target without git names the absent git for a branch, and a start
/// without a branch still runs.
///
/// The search path of the Target is one empty folder. The start with
/// `--branch work` exits 1 with the `git_unavailable` line, and the tree
/// stays on `main`. The start without `--branch` exits 0, and `show`
/// prints the branch `-`.
///
///
/// A fake git whose `status` call sleeps past its bound comes next. The
/// start exits 1 with the `checkout_failed` line, and the line names
/// `status` and `timeout`. Then the checkout of the fake git sleeps past
/// its bound. That start gives the line of a tree between two branches,
/// and the line names `git status`. After each start the fake git and
/// its child are gone. Nothing starts.
///
/// Falsification: give `not_a_git_tree` for a git that does not start.
/// The first start then prints the wrong line, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_absent_git_names_itself() {
    let bench = Bench::start().await;
    bench.add(AGENT, FakeType::Codex, Hup::Default).await;
    let trees = Trees::install(&bench);
    let repo = trees.tree("repo");
    let empty = trees.root.join("empty-bin");
    std::fs::create_dir(&empty).expect("the empty folder");
    set_path(&bench, &empty);

    let refused = new_in(&bench, &repo, &["--branch", "work"]).await;
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    let line = english().get("error-agent-git-unavailable");
    assert!(refused.stderr.contains(&line), "{}", refused.stderr);
    assert_eq!(branch_of(&trees.root, &repo), "main");
    assert_nothing_started(&bench).await;

    let started = new_in(&bench, &repo, &["--name", "n1"]).await;
    assert_eq!(started.code, 0, "{}", started.stderr);
    assert_eq!(shown_field(&bench, "n1", "Branch").await, "-");
    assert_eq!(
        shown_json(&bench, "n1").await["branch"],
        serde_json::Value::Null
    );
    let stopped = bench
        .on_controller(&["agent", "session", "stop", &bench.prefix(), "n1"])
        .await;
    assert_eq!(stopped.code, 0, "{}", stopped.stderr);

    // A git that sleeps past its bound. The bounds of the case are short.
    let hanging = trees.root.join("hanging-bin");
    std::fs::create_dir(&hanging).expect("the fake folder");
    let fake = hanging.join("git");
    std::fs::write(&fake, HANGING_GIT.replace("@HERE@", &quoted(&hanging)))
        .expect("the fake git writes");
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755))
        .expect("the fake git mode");
    // macOS checks a new script at its first start. That check can take
    // longer than the short bounds, so the fake starts once here. No hang
    // mark exists yet, so the start writes no file.
    let warm = std::process::Command::new(&fake)
        .args(["-C", "/", "warm"])
        .stderr(std::process::Stdio::null())
        .status()
        .expect("the fake git starts");
    assert!(warm.success(), "the first start of the fake git: {warm}");
    set_path(&bench, &hanging);
    bench
        .fixture
        .target
        .daemon()
        .agent()
        .set_git_bounds(lptr_cap_agent::git::Bounds {
            read: Duration::from_millis(400),
            checkout: Duration::from_millis(800),
            grace: Duration::from_millis(300),
        });
    let starts_before = bench.fakes.starts(AGENT).len();

    std::fs::write(hanging.join("hang"), "status").expect("the hang mark");
    let slow_status = new_in(&bench, &repo, &["--branch", "work"]).await;
    assert_eq!(slow_status.code, 1, "{}", slow_status.stderr);
    let line = english().get1("error-agent-checkout-failed", "detail", "status: timeout");
    assert!(slow_status.stderr.contains(&line), "{}", slow_status.stderr);
    let pids = take_pids(&hanging);
    assert_eq!(pids.len(), 2, "the fake git and its child: {pids:?}");
    assert!(
        hung_call_ended(&pids),
        "the hung status call left a process: {pids:?}"
    );

    std::fs::write(hanging.join("hang"), "checkout").expect("the hang mark");
    let slow_checkout = new_in(&bench, &repo, &["--branch", "work"]).await;
    assert_eq!(slow_checkout.code, 1, "{}", slow_checkout.stderr);
    let line = english().get("error-agent-checkout-timeout");
    assert!(line.contains("between two branches"), "{line}");
    assert!(line.contains("git status"), "{line}");
    assert!(
        slow_checkout.stderr.contains(&line),
        "{}",
        slow_checkout.stderr
    );
    let pids = take_pids(&hanging);
    assert_eq!(pids.len(), 2, "the fake git and its child: {pids:?}");
    assert!(
        hung_call_ended(&pids),
        "the hung checkout left a process: {pids:?}"
    );

    assert_eq!(bench.list_json().await["sessions"], serde_json::json!([]));
    assert_eq!(
        bench.fakes.starts(AGENT).len(),
        starts_before,
        "no agent started after a timeout"
    );
}

/// A removal of the Agent during the branch step of a start is refused.
///
/// The checkout of the start waits in a fake git. In that time the
/// removal of the Agent on the Target exits 1 with the `agent_busy` line.
/// The line names no session: none runs yet. The Agent stays in the
/// registry. No fake agent ran, and no record file exists. The checkout
/// then goes on. The start exits 0, and its session runs for an Agent
/// that the registry holds. After the stop of the session the removal
/// exits 0: the start left no mark.
///
/// Falsification: read the entry of `start` with no start mark. The
/// removal during the checkout then exits 0, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_during_the_branch_step_is_refused() {
    let bench = Bench::start().await;
    bench.add(AGENT, FakeType::Codex, Hup::Default).await;
    let trees = Trees::install(&bench);
    let repo = trees.tree("repo");
    let gated = trees.root.join("gated-bin");
    std::fs::create_dir(&gated).expect("the fake folder");
    let fake = gated.join("git");
    std::fs::write(&fake, GATED_GIT.replace("@HERE@", &quoted(&gated)))
        .expect("the fake git writes");
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755))
        .expect("the fake git mode");
    set_path(&bench, &gated);
    let record_file = bench.fixture.target.dir().join("agent-sessions.json");

    // The checkout goes on before any check of the case, so a failed
    // check leaves no start that waits.
    let during_checkout = async {
        let deadline = tokio::time::Instant::now() + WAIT_BOUND;
        let mut waits = gated.join("waiting").exists();
        while !waits && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
            waits = gated.join("waiting").exists();
        }
        let refused = bench.on_target(&["agent", "remove", AGENT]).await;
        let shown = bench.on_target(&["agent", "show", AGENT]).await;
        let starts = bench.fakes.starts(AGENT).len();
        let recorded = record_file.exists();
        std::fs::write(gated.join("go"), "").expect("the checkout goes on");
        (waits, refused, shown, starts, recorded)
    };
    let (started, (waits, refused, shown, starts, recorded)) = tokio::join!(
        new_in(&bench, &repo, &["--branch", "work", "--name", "r1"]),
        during_checkout
    );

    assert!(waits, "the checkout of the start waits");
    assert_eq!(refused.code, 1, "{}", refused.stdout_text());
    let line = english().get2("error-agent-busy", "id", AGENT, "sessions", "-");
    assert!(refused.stderr.contains(&line), "{}", refused.stderr);
    assert_eq!(shown.code, 0, "the Agent stays: {}", shown.stderr);
    assert_eq!(starts, 0, "no agent ran before the end of the checkout");
    assert!(!recorded, "no record before the end of the checkout");

    assert_eq!(started.code, 0, "{}", started.stderr);
    assert_eq!(started.stdout_text(), "r1\n");
    assert!(
        bench.fakes.wait_ready(AGENT, 1, WAIT_BOUND),
        "the agent runs"
    );
    let row = bench.row("r1").await.expect("the row of r1");
    assert_eq!(row["state"], "running", "{row}");
    assert_eq!(row["agent"], AGENT, "{row}");
    let held = bench.on_target(&["agent", "show", AGENT]).await;
    assert_eq!(
        held.code, 0,
        "the registry holds the Agent: {}",
        held.stderr
    );

    let stopped = bench
        .on_controller(&["agent", "session", "stop", &bench.prefix(), "r1"])
        .await;
    assert_eq!(stopped.code, 0, "{}", stopped.stderr);
    let removed = bench.on_target(&["agent", "remove", AGENT]).await;
    assert_eq!(
        removed.code, 0,
        "the start left no mark: {}",
        removed.stderr
    );
}

/// The folders of the `file agent` cases: a folder, a link to it, and a
/// file, all on the Target.
struct Files {
    /// The folder.
    work: PathBuf,
    /// The relative link to the folder.
    link: PathBuf,
    /// The file.
    file: PathBuf,
    /// A path that does not exist.
    missing: PathBuf,
}

impl Files {
    /// Make the folder, the link, and the file under the bench.
    fn make(bench: &Bench) -> Self {
        let files = bench
            .folder("files")
            .canonicalize()
            .expect("the folder resolves");
        let work = files.join("work");
        std::fs::create_dir(&work).expect("the folder");
        let link = files.join("to-work");
        std::os::unix::fs::symlink("work", &link).expect("the link");
        let file = files.join("a-file");
        std::fs::write(&file, b"F").expect("the file");
        Self {
            work,
            link,
            file,
            missing: files.join("nosuch"),
        }
    }
}

/// One `file agent` command of the Controller with `-d`.
async fn file_agent(bench: &Bench, path: &Path, extra: &[&str]) -> Output {
    let remote = format!("{}:{}", bench.prefix(), path.display());
    let mut args = vec!["file", "agent", &remote, "--agent", AGENT];
    args.extend_from_slice(extra);
    args.push("-d");
    bench.on_controller(&args).await
}

/// `file agent` follows a link to a folder and starts the session there.
///
/// The start prints `f1`. `show` reads the absolute path of the link as
/// the directory: the path as named, as `file terminal` keeps it. The
/// fake agent runs in the folder behind the link.
///
/// Falsification: drop the name of the start in `file agent`. The start
/// then prints `0`, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_agent_starts_in_the_folder() {
    let bench = Bench::start().await;
    bench.add(AGENT, FakeType::Codex, Hup::Default).await;
    let files = Files::make(&bench);

    let started = file_agent(&bench, &files.link, &["--name", "f1"]).await;
    assert_eq!(started.code, 0, "{}", started.stderr);
    assert_eq!(started.stdout_text(), "f1\n");
    let named = files.link.display().to_string();
    assert_eq!(shown_field(&bench, "f1", "Directory").await, named);
    assert_eq!(shown_json(&bench, "f1").await["directory"], named.as_str());
    assert!(
        bench.fakes.wait_ready(AGENT, 1, WAIT_BOUND),
        "the agent runs"
    );
    let pwd = bench
        .fakes
        .last(AGENT, "PWD")
        .expect("the fixture names PWD");
    assert_eq!(
        Path::new(&pwd).canonicalize().expect("the PWD resolves"),
        files.work,
        "the agent runs in the folder"
    );
}

/// `file agent` on a file or a missing path fails before any session.
///
/// The case starts `f1` in the folder first. The start on the file exits
/// 1 with the `not_a_folder` line. The start on the missing path exits 1
/// with the `not_found` line. The list then holds `f1` alone.
/// The Service log holds one session start line: the one of `f1`.
/// A start that names no Point exits 1 with the line of the missing
/// Point: `file agent` needs a Point.
///
/// Falsification: skip the folder check of `file agent`. The file then
/// reaches the start, the Target refuses it with a directory code, and
/// the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_agent_fails_before_any_session_on_a_file() {
    let log = LogSink::install_with(LOG_FILTER);
    let bench = Bench::start().await;
    bench.add(AGENT, FakeType::Codex, Hup::Default).await;
    let files = Files::make(&bench);
    let started = file_agent(&bench, &files.work, &["--name", "f1"]).await;
    assert_eq!(started.code, 0, "{}", started.stderr);
    assert!(
        bench.fakes.wait_ready(AGENT, 1, WAIT_BOUND),
        "the agent runs"
    );

    let on_file = file_agent(&bench, &files.file, &[]).await;
    assert_eq!(on_file.code, 1, "{}", on_file.stderr);
    assert_eq!(
        on_file.stderr.lines().collect::<Vec<_>>(),
        vec![format!("error: {} is not a folder", files.file.display())]
    );
    let on_missing = file_agent(&bench, &files.missing, &[]).await;
    assert_eq!(on_missing.code, 1, "{}", on_missing.stderr);
    assert_eq!(
        on_missing.stderr.lines().collect::<Vec<_>>(),
        vec![format!(
            "error: {} does not exist on the target point",
            files.missing.display()
        )]
    );

    let folder = files.work.display().to_string();
    let no_point = bench
        .on_controller(&["file", "agent", &folder, "--agent", AGENT, "-d"])
        .await;
    assert_eq!(no_point.code, 1, "{}", no_point.stderr);
    let line = english().get("error-no-default-point");
    assert!(no_point.stderr.contains(&line), "{}", no_point.stderr);

    let names: Vec<String> = bench.list_json().await["sessions"]
        .as_array()
        .expect("the list holds sessions")
        .iter()
        .filter_map(|row| row["name"].as_str().map(str::to_string))
        .collect();
    assert_eq!(names, vec!["f1".to_string()]);
    assert_eq!(bench.fakes.starts(AGENT).len(), 1, "one fixture start");
    assert_eq!(
        log.lines_with("agent session start").len(),
        1,
        "one session start: {:?}",
        log.lines_with("session start")
    );
    assert!(log.lines_with("terminal session start").is_empty());
}

/// `file agent` with `--branch` checks the branch out before the start.
///
/// The folder is a git tree on a clean `main`. The start with `--branch
/// work` prints its name. The tree then reads `work` in git, and `show`
/// prints the branch `work`. The Target ran the checkout call.
///
/// Falsification: drop the branch of the start in `file agent`. The tree
/// then stays on `main`, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_agent_with_a_branch_checks_it_out() {
    let bench = Bench::start().await;
    bench.add(AGENT, FakeType::Codex, Hup::Default).await;
    let trees = Trees::install(&bench);
    let repo = trees.tree("repo");

    let started = file_agent(&bench, &repo, &["--branch", "work", "--name", "fb"]).await;
    assert_eq!(started.code, 0, "{}", started.stderr);
    assert_eq!(started.stdout_text(), "fb\n");
    assert_eq!(branch_of(&trees.root, &repo), "work");
    assert!(repo.join("b.txt").exists(), "the work commit is out");
    assert_eq!(shown_field(&bench, "fb", "Branch").await, "work");
    assert_eq!(shown_json(&bench, "fb").await["branch"], "work");
    let calls = trees.take_calls();
    assert_eq!(
        calls.last().map(String::as_str),
        Some(format!("-C {} checkout work", repo.display()).as_str()),
        "{calls:?}"
    );
}

/// A resume reads the current branch of the directory and stores it.
///
/// The session starts in a tree on `main` with no `--branch`, and its
/// record holds `main`. The agent ends on its stop key. The tree then
/// goes to `work` by hand. The attach starts the agent again. `show`
/// reads the branch `work`, and so does the record file. The resume ran
/// one git call, the current branch read, and no checkout.
///
/// Falsification: store no branch in a resume. `show` then prints `-`,
/// and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resume_stores_the_current_branch() {
    let bench = Bench::start().await;
    bench.add(AGENT, FakeType::Codex, Hup::Default).await;
    let trees = Trees::install(&bench);
    let repo = trees.tree("repo");
    let prefix = bench.prefix();

    let started = new_in(&bench, &repo, &["--name", "r1"]).await;
    assert_eq!(started.code, 0, "{}", started.stderr);
    assert!(
        bench.fakes.wait_ready(AGENT, 1, WAIT_BOUND),
        "the agent runs"
    );
    assert_eq!(shown_field(&bench, "r1", "Branch").await, "main");
    assert!(
        shown_json(&bench, "r1").await["native_id"].is_string(),
        "the record holds the native ID of the resume"
    );

    // The stop key of the type is `/quit` and Enter.
    let sent = bench
        .on_controller(&["agent", "session", "send", &prefix, "r1", "/quit"])
        .await;
    assert_eq!(sent.code, 0, "{}", sent.stderr);
    let record = || {
        bench.records()["sessions"]
            .as_array()
            .and_then(|records| {
                records
                    .iter()
                    .find(|record| record["name"] == "r1")
                    .cloned()
            })
            .expect("the record of r1")
    };
    assert!(
        common::holders::wait_until(WAIT_BOUND, || record()["state"] == "ended"),
        "the record reads ended: {}",
        record()
    );
    assert_eq!(record()["branch"], "main");

    git(&trees.root, &repo, &["checkout", "-q", "work"]);
    trees.take_calls();
    let control = ControlClient::spawn(&bench, "r1");
    assert_eq!(control.next_type().as_deref(), Some("attached"));
    assert_eq!(control.detach(), Some(0));
    assert!(
        bench.fakes.wait_ready(AGENT, 2, WAIT_BOUND),
        "the agent runs again"
    );

    assert_eq!(shown_field(&bench, "r1", "Branch").await, "work");
    assert_eq!(record()["branch"], "work");
    assert_eq!(record()["state"], "running");
    let calls = trees.take_calls();
    assert!(
        calls.contains(&format!("-C {} branch --show-current", repo.display())),
        "{calls:?}"
    );
    assert!(
        !calls.iter().any(|call| call.contains(" checkout ")),
        "a resume runs no checkout: {calls:?}"
    );
    assert_eq!(branch_of(&trees.root, &repo), "work");
}
