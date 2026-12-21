//! Command-line tests of `lptr file get --recursive`, `lptr file put
//! --recursive`, and the recursive usage errors.
//!
//! One Target and one Controller run inside the test process, over the
//! loopback address. The Target serves a fixture home in a temporary
//! folder on the local disk. A command of the Controller runs in a local
//! folder of its own. No case advertises or browses on the local
//! network.

mod common;

use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::services::{
    Fixture, Guard, Output, check_full_row, check_last_progress, progress_draws, progress_parts,
    wait_for_output_within,
};
use sha2::{Digest, Sha256};

/// One MiB.
const MIB: u64 = 1024 * 1024;

/// A fixed modification time of the fixtures, in seconds.
const MTIME: i64 = 1_767_323_045;

/// One Target with a fixture home, one Controller, and a local folder.
struct Tree {
    /// The Target and the Controller.
    fixture: Fixture,
    /// The folder that holds the home of the Target.
    root: tempfile::TempDir,
    /// The current folder of the commands of the Controller.
    local: tempfile::TempDir,
}

impl Tree {
    /// Start the two Services and set the home of the Target.
    async fn start() -> Self {
        let fixture = Fixture::start(1).await;
        let root = tempfile::TempDir::new().expect("the fixture root must exist");
        let local = tempfile::TempDir::new().expect("the local folder must exist");
        std::fs::create_dir(root.path().join("home")).expect("the home must exist");
        fixture
            .target
            .daemon()
            .files()
            .set_home(root.path().join("home"));
        Self {
            fixture,
            root,
            local,
        }
    }

    /// The home of the Target.
    fn home(&self) -> PathBuf {
        self.root.path().join("home")
    }

    /// The current folder of the Controller commands.
    fn local(&self) -> &Path {
        self.local.path()
    }

    /// The files service of the Target.
    fn files(&self) -> &Arc<lptr_daemon::FilesService> {
        self.fixture.target.daemon().files()
    }

    /// One remote argument: the Target prefix, a colon, and the path.
    fn remote(&self, path: &str) -> String {
        format!("{}:{path}", self.fixture.target_prefix())
    }

    /// Run one `file` command of the Controller and take its output.
    async fn file(&self, arguments: &[&str]) -> Output {
        self.file_env(&[], arguments).await
    }

    /// Run one `file` command with extra variables and take its output.
    async fn file_env(&self, variables: &[(&str, &str)], arguments: &[&str]) -> Output {
        self.file_within(common::services::CLI_BOUND, variables, arguments)
            .await
    }

    /// Run one `file` command inside `bound` and take its output.
    async fn file_within(
        &self,
        bound: Duration,
        variables: &[(&str, &str)],
        arguments: &[&str],
    ) -> Output {
        let mut command = Fixture::command(self.fixture.controllers[0].dir(), "C");
        command
            .current_dir(self.local())
            .env_remove("LPTR_POINT")
            .envs(variables.iter().copied())
            .arg("file")
            .args(arguments);
        let child = command.spawn().expect("the lptr binary must start");
        wait_for_output_within(Guard::new(child), bound).await
    }
}

/// What a compare reads of one path of a tree.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    /// A folder and its permission bits.
    Folder(u32),
    /// A file, its permission bits, its time, and the hash of its bytes.
    File(u32, i64, String),
    /// A link and its target text.
    Link(PathBuf),
}

/// Read every path of a tree, relative to its root, without following
/// a link. The root itself is the empty path.
fn snapshot(root: &Path) -> BTreeMap<PathBuf, Node> {
    let mut nodes = BTreeMap::new();
    let meta = std::fs::metadata(root).expect("the root must exist");
    nodes.insert(PathBuf::new(), Node::Folder(meta.mode() & 0o7777));
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).expect("the folder must list") {
            let path = entry.expect("the entry must read").path();
            let meta = std::fs::symlink_metadata(&path).expect("stat");
            let rel = path
                .strip_prefix(root)
                .expect("below the root")
                .to_path_buf();
            let node = if meta.file_type().is_symlink() {
                Node::Link(std::fs::read_link(&path).expect("readlink"))
            } else if meta.is_dir() {
                folders.push(path.clone());
                Node::Folder(meta.mode() & 0o7777)
            } else {
                Node::File(meta.mode() & 0o7777, meta.mtime(), sha_of(&path))
            };
            nodes.insert(rel, node);
        }
    }
    nodes
}

/// The SHA-256 of one file as hex text.
fn sha_of(path: &Path) -> String {
    let mut hasher = Sha256::new();
    let mut file = std::fs::File::open(path).expect("the file must open");
    let mut buffer = vec![0; 1 << 20];
    loop {
        let read = file.read(&mut buffer).expect("the file must read");
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Write one file with a mode and the fixed time.
fn write_file(path: &Path, bytes: &[u8], mode: u32) {
    std::fs::write(path, bytes).expect("write");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    std::fs::File::options()
        .write(true)
        .open(path)
        .expect("open")
        .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(MTIME as u64))
        .expect("the time must apply");
}

/// Build the fixture tree of the round trip under `folder`.
///
/// The tree holds a nested folder and an executable script with set
/// times. It also holds a link to a file, a link outside the tree, and a
/// dangling link. The script has the set-user-ID bit, `sub` the
/// set-group-ID bit, and `sub/deep` the sticky bit. The root has the
/// mode 0750.
fn build_tree(folder: &Path) {
    std::fs::create_dir_all(folder.join("sub/deep")).expect("mkdir");
    write_file(&folder.join("a.txt"), b"alpha\n", 0o644);
    write_file(&folder.join("run.sh"), b"#!/bin/sh\necho hi\n", 0o4755);
    write_file(&folder.join("sub/b.bin"), &[7u8; 200_000], 0o600);
    write_file(&folder.join("sub/deep/c.txt"), b"gamma", 0o640);
    std::os::unix::fs::symlink("a.txt", folder.join("to-a")).expect("link");
    std::os::unix::fs::symlink("/etc/hostname", folder.join("outside")).expect("link");
    std::os::unix::fs::symlink("missing/target", folder.join("dangling")).expect("link");
    for (path, mode) in [("sub/deep", 0o1755), ("sub", 0o2750), ("", 0o750)] {
        std::fs::set_permissions(folder.join(path), std::fs::Permissions::from_mode(mode))
            .expect("chmod");
    }
}

/// The snapshot of a tree with the three special bits removed.
fn without_special_bits(nodes: BTreeMap<PathBuf, Node>) -> BTreeMap<PathBuf, Node> {
    nodes
        .into_iter()
        .map(|(path, node)| {
            let node = match node {
                Node::Folder(mode) => Node::Folder(mode & 0o777),
                Node::File(mode, mtime, hash) => Node::File(mode & 0o777, mtime, hash),
                link => link,
            };
            (path, node)
        })
        .collect()
}

/// The fixture tree goes to the Target with `file put -r`. It comes back
/// with `file get -r`. Each copy compares equal by name, link text,
/// mode, time, and bytes, with the root. Each copy has no special bit.
///
/// Falsification: follow a link in `walk_tree`. The link then arrives
/// as a file, and the test goes RED. Keep the special bits in
/// `TREE_MODE_BITS`, or drop the root mode: the test goes RED too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn round_trip() {
    let tree = Tree::start().await;
    let source = tree.local().join("tree");
    build_tree(&source);
    std::fs::create_dir(tree.home().join("dest")).expect("mkdir");
    let output = tree
        .file(&["put", "tree", &tree.remote("dest"), "--recursive"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert!(output.stderr.is_empty(), "{}", output.stderr);
    let remote = tree.home().join("dest/tree");
    let expected = without_special_bits(snapshot(&source));
    assert_ne!(expected, snapshot(&source), "the fixture has special bits");
    assert_eq!(
        snapshot(&remote),
        expected,
        "the remote copy compares equal"
    );

    std::fs::create_dir(tree.local().join("back")).expect("mkdir");
    let output = tree
        .file(&["get", &tree.remote("dest/tree"), "back", "--recursive"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert!(output.stderr.is_empty(), "{}", output.stderr);
    let copy = tree.local().join("back/tree");
    assert_eq!(snapshot(&copy), expected, "the copy compares equal");
    assert_eq!(
        std::fs::read_link(copy.join("outside")).expect("readlink"),
        PathBuf::from("/etc/hostname"),
        "a link outside the tree keeps its text"
    );
    assert_eq!(
        std::fs::read_link(copy.join("dangling")).expect("readlink"),
        PathBuf::from("missing/target"),
        "a dangling link keeps its text"
    );
    for folder in [&remote, &copy] {
        let names: Vec<String> = std::fs::read_dir(folder)
            .expect("list")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert!(
            names.iter().all(|name| !name.ends_with(".lptr-part")),
            "no temporary file remains: {names:?}"
        );
    }
}

/// The copy-by-name rule holds. An existing folder takes the tree under
/// its name. A new name becomes the copy, and a trailing slash changes
/// nothing. A folder without `-r` exits 1 with `not_a_file`.
///
/// Falsification: always join the remote name in `tree_destination`.
/// The new name then holds `dir`, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn copy_by_name() {
    let tree = Tree::start().await;
    let dir = tree.home().join("dir");
    std::fs::create_dir(&dir).expect("mkdir");
    write_file(&dir.join("a.txt"), b"a", 0o644);
    std::fs::create_dir(tree.local().join("out")).expect("mkdir");

    let output = tree.file(&["get", &tree.remote("dir"), "out", "-r"]).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(
        std::fs::read(tree.local().join("out/dir/a.txt")).expect("read"),
        b"a"
    );

    let output = tree.file(&["get", &tree.remote("dir"), "new", "-r"]).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(
        std::fs::read(tree.local().join("new/a.txt")).expect("read"),
        b"a"
    );

    let output = tree
        .file(&["get", &tree.remote("dir/"), "out2", "-r"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(
        std::fs::read(tree.local().join("out2/a.txt")).expect("read"),
        b"a"
    );

    let output = tree.file(&["get", &tree.remote("dir"), "x"]).await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert!(
        output
            .stderr
            .contains(&format!("{} is not a file", dir.display())),
        "{}",
        output.stderr
    );
    assert!(!tree.local().join("x").exists());
}

/// A conflict inside a tree skips that file and lists it, for a put and
/// for a get. The rest arrives, the existing files stay unchanged, and
/// the exit code is 1. With `--overwrite` the files are replaced, and
/// the exit code is 0.
///
/// Falsification: replace an existing file in `receive_tree`. The remote
/// file then changes, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conflicts_skipped() {
    let tree = Tree::start().await;
    let source = tree.local().join("src");
    std::fs::create_dir(&source).expect("mkdir");
    for index in 1..=5 {
        let text = format!("local {index}");
        write_file(
            &source.join(format!("f{index}.txt")),
            text.as_bytes(),
            0o644,
        );
    }
    let dest = tree.home().join("src");
    std::fs::create_dir(&dest).expect("mkdir");
    std::fs::write(dest.join("f1.txt"), b"theirs 1").expect("write");
    std::fs::write(dest.join("f3.txt"), b"theirs 3").expect("write");
    let output = tree.file(&["put", "src", &tree.remote("~"), "-r"]).await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    for name in ["f1.txt", "f3.txt"] {
        assert!(
            output.stderr.contains(&format!("skipped {name}: exists")),
            "{name} is listed: {}",
            output.stderr
        );
    }
    assert_eq!(
        std::fs::read(dest.join("f1.txt")).expect("read"),
        b"theirs 1"
    );
    assert_eq!(
        std::fs::read(dest.join("f3.txt")).expect("read"),
        b"theirs 3"
    );
    for index in [2, 4, 5] {
        assert_eq!(
            std::fs::read(dest.join(format!("f{index}.txt"))).expect("read"),
            format!("local {index}").as_bytes()
        );
    }
    let output = tree
        .file(&["put", "src", &tree.remote("~"), "-r", "--overwrite"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(
        std::fs::read(dest.join("f1.txt")).expect("read"),
        b"local 1"
    );
    assert_eq!(
        std::fs::read(dest.join("f3.txt")).expect("read"),
        b"local 3"
    );

    let dir = tree.home().join("five");
    std::fs::create_dir(&dir).expect("mkdir");
    for index in 1..=5 {
        write_file(
            &dir.join(format!("f{index}.txt")),
            format!("remote {index}").as_bytes(),
            0o644,
        );
    }
    let local = tree.local().join("five");
    std::fs::create_dir(&local).expect("mkdir");
    std::fs::write(local.join("f2.txt"), b"mine 2").expect("write");
    std::fs::write(local.join("f4.txt"), b"mine 4").expect("write");

    let output = tree.file(&["get", &tree.remote("five"), "-r"]).await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    for name in ["f2.txt", "f4.txt"] {
        assert!(
            output.stderr.contains(&format!("skipped {name}: exists")),
            "{name} is listed: {}",
            output.stderr
        );
    }
    assert_eq!(
        std::fs::read(local.join("f2.txt")).expect("read"),
        b"mine 2"
    );
    assert_eq!(
        std::fs::read(local.join("f4.txt")).expect("read"),
        b"mine 4"
    );
    for index in [1, 3, 5] {
        assert_eq!(
            std::fs::read(local.join(format!("f{index}.txt"))).expect("read"),
            format!("remote {index}").as_bytes()
        );
    }

    let output = tree
        .file(&["get", &tree.remote("five"), "-r", "--overwrite"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(
        std::fs::read(local.join("f2.txt")).expect("read"),
        b"remote 2"
    );
    assert_eq!(
        std::fs::read(local.join("f4.txt")).expect("read"),
        b"remote 4"
    );
}

/// A FIFO and a socket in a tree are skipped and listed, for a get and
/// for a put. The rest arrives, and the exit code is 0 with the skip
/// lines. A second get meets a conflict beside the same two entries.
/// It exits 1, lists all three, and leaves the existing file unchanged.
///
/// Falsification: send a special file as a file in `walk_tree`. The read
/// then blocks or fails, and the test goes RED. Let a conflict leave the
/// partial state unset: the second get exits 0, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn special_files_skipped() {
    let tree = Tree::start().await;
    let dir = tree.home().join("mixed");
    std::fs::create_dir(&dir).expect("mkdir");
    write_file(&dir.join("a.txt"), b"a", 0o644);
    let fifo = std::ffi::CString::new(dir.join("pipe").into_os_string().into_encoded_bytes())
        .expect("no NUL");
    // SAFETY: the pointer names a NUL-terminated path that lives for the
    // whole call.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
    let _socket = std::os::unix::net::UnixListener::bind(dir.join("sock")).expect("bind");

    let output = tree.file(&["get", &tree.remote("mixed"), "-r"]).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    for name in ["pipe", "sock"] {
        assert!(
            output
                .stderr
                .contains(&format!("skipped {name}: special_file")),
            "{name} is listed: {}",
            output.stderr
        );
    }
    let local = tree.local().join("mixed");
    assert_eq!(std::fs::read(local.join("a.txt")).expect("read"), b"a");
    assert!(!local.join("pipe").exists() && !local.join("sock").exists());

    // The put half: the local tree holds the two special files.
    let fifo = std::ffi::CString::new(local.join("pipe").into_os_string().into_encoded_bytes())
        .expect("no NUL");
    // SAFETY: the pointer names a NUL-terminated path that lives for the
    // whole call.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
    let _local_socket = std::os::unix::net::UnixListener::bind(local.join("sock")).expect("bind");
    std::fs::create_dir(tree.home().join("up")).expect("mkdir");
    let output = tree.file(&["put", "mixed", &tree.remote("up"), "-r"]).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    for name in ["pipe", "sock"] {
        assert!(
            output
                .stderr
                .contains(&format!("skipped {name}: special_file")),
            "{name} is listed: {}",
            output.stderr
        );
    }
    let remote = tree.home().join("up/mixed");
    assert_eq!(std::fs::read(remote.join("a.txt")).expect("read"), b"a");
    assert!(!remote.join("pipe").exists() && !remote.join("sock").exists());

    // The conflict half: the local copy holds `a.txt` already.
    std::fs::write(local.join("a.txt"), b"local").expect("write");
    let output = tree.file(&["get", &tree.remote("mixed"), "-r"]).await;
    assert_eq!(output.code, 1, "a conflict gives exit 1: {}", output.stderr);
    for line in [
        "skipped pipe: special_file",
        "skipped sock: special_file",
        "skipped a.txt: exists",
    ] {
        assert!(
            output.stderr.contains(line),
            "{line} is listed: {}",
            output.stderr
        );
    }
    assert_eq!(
        std::fs::read(local.join("a.txt")).expect("read"),
        b"local",
        "the existing file is unchanged"
    );
}

/// A tree entry whose path below the root passes 4096 bytes gives one
/// skipped line. The line holds the start of the path and
/// `name_invalid`. The walk goes on: the sibling after it arrives, and
/// the end of the tree comes with its counts. The get exits 1.
///
/// The tree is made through descriptors. On Linux the last folder of the
/// chain opens by its path, so the skipped entry is the long file. A host
/// with a shorter `PATH_MAX` skips an earlier folder of the chain. The
/// same lines hold there.
///
/// Falsification: let the walk queue the long path whole. The skipped
/// report then does not encode, the get ends with the lost connection,
/// and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_skips_an_entry_with_a_long_path() {
    use common::deep::{LongTree, PROTOCOL_PATH_BYTES};
    let tree = Tree::start().await;
    let source = tree.home().join("tree");
    let long = LongTree::make(&source);
    let long_rel = long.long_rel();
    // The whole chain opens by its path on Linux.
    let whole = std::fs::metadata(source.join(long.chain(long.levels))).is_ok();

    let output = tree.file(&["get", &tree.remote("tree"), "out", "-r"]).await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    let lines: Vec<&str> = output.stderr.lines().collect();
    let [line] = lines.as_slice() else {
        panic!("one skipped line: {}", output.stderr);
    };
    let rel = line
        .strip_prefix("skipped ")
        .and_then(|rest| rest.strip_suffix(": name_invalid"))
        .unwrap_or_else(|| panic!("a skipped line with name_invalid: {line}"));
    assert!(rel.len() <= PROTOCOL_PATH_BYTES, "{} bytes", rel.len());
    assert!(long_rel.starts_with(rel), "the start of the chain: {rel}");
    if whole {
        assert_eq!(rel, &long_rel[..PROTOCOL_PATH_BYTES], "the cut long file");
    }
    // The skipped entry is the first path of the chain that does not open
    // by its path. Its folder still opens.
    let (parent, _) = rel.rsplit_once('/').expect("the entry is in the chain");
    assert!(std::fs::symlink_metadata(source.join(parent)).is_ok());
    assert!(std::fs::symlink_metadata(source.join(rel)).is_err());
    let out = tree.local().join("out");
    assert_eq!(std::fs::read(out.join("a_top")).expect("read"), b"TOP");
    assert_eq!(
        std::fs::read(out.join("zz_after")).expect("the sibling after it arrives"),
        b"AFTER"
    );
    // The copy holds each folder above the skipped entry, and nothing
    // below them.
    let levels = rel.split('/').count() - 1;
    let last = long
        .descend(&out, levels)
        .expect("each folder above the skipped entry arrives");
    assert!(last.child(&long.level).is_err() && last.read(&long.long).is_err());

    let output = tree
        .file(&["get", &tree.remote("tree"), "json", "-r", "--json"])
        .await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    let documents: Vec<serde_json::Value> = output
        .lines()
        .iter()
        .map(|line| serde_json::from_str(line).expect("one JSON line"))
        .collect();
    let skipped = serde_json::json!({
        "type": "entry",
        "rel": rel,
        "status": "skipped",
        "reason": "name_invalid"
    });
    assert_eq!(
        documents
            .iter()
            .filter(|document| **document == skipped)
            .count(),
        1,
        "{documents:?}"
    );
    assert_eq!(
        documents.last(),
        Some(&serde_json::json!({"type": "end", "files": 2, "skipped": 1})),
        "the end of the tree with its counts"
    );
}

/// A long path whose byte 4096 is inside a character loses the whole
/// character in its skipped line. The line holds the first 4095 bytes,
/// and the walk goes on to the sibling after it.
///
/// On a host with a shorter `PATH_MAX`, an earlier folder of the chain
/// is the skipped entry. Its name is ASCII, so the line holds a start of
/// the long path there.
///
/// Falsification: cut the path in the walk at 4096 bytes alone. The
/// skipped line then holds half a character, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_cuts_a_long_path_at_a_character() {
    use common::deep::{LongTree, PROTOCOL_PATH_BYTES};
    let tree = Tree::start().await;
    let source = tree.home().join("tree");
    let long = LongTree::make_wide(&source);
    let long_rel = long.long_rel();
    assert!(!long_rel.is_char_boundary(PROTOCOL_PATH_BYTES));
    let whole = std::fs::metadata(source.join(long.chain(long.levels))).is_ok();

    let output = tree.file(&["get", &tree.remote("tree"), "out", "-r"]).await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    let lines: Vec<&str> = output.stderr.lines().collect();
    let [line] = lines.as_slice() else {
        panic!("one skipped line: {}", output.stderr);
    };
    let rel = line
        .strip_prefix("skipped ")
        .and_then(|rest| rest.strip_suffix(": name_invalid"))
        .unwrap_or_else(|| panic!("a skipped line with name_invalid: {line}"));
    assert!(long_rel.starts_with(rel), "the start of the path: {rel}");
    if whole {
        assert_eq!(
            rel,
            &long_rel[..PROTOCOL_PATH_BYTES - 1],
            "the cut before the split character"
        );
    }
    let out = tree.local().join("out");
    assert_eq!(
        std::fs::read(out.join("zz_after")).expect("the sibling after it arrives"),
        b"AFTER"
    );
}

/// Entries with unsafe names are rejected and listed with
/// `name_invalid`. The hook sends a link to the parent of the root, then
/// a file below that link. The link stays a link, and the file is
/// rejected. Nothing exists outside the destination, and
/// the good entries arrive. A reason with terminal escapes prints as one
/// fixed word.
///
/// Falsification: drop the check of `safe_relative` in
/// `TreeWriter::entry`, or follow links in `Folder::child`. A name then
/// escapes the destination, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsafe_names_rejected() {
    let tree = Tree::start().await;
    let dir = tree.home().join("dir");
    std::fs::create_dir(&dir).expect("mkdir");
    write_file(&dir.join("good.txt"), b"good", 0o644);
    tree.files().send_unsafe_tree_names();
    std::fs::create_dir(tree.local().join("sub")).expect("mkdir");
    let output = tree
        .file(&["get", &tree.remote("dir"), "sub/dest", "-r", "--json"])
        .await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    let rejected = output.stderr.matches(": name_invalid").count();
    assert_eq!(rejected, 6, "six names are rejected: {}", output.stderr);
    assert!(
        output.stderr.contains("rejected jump/x: name_invalid"),
        "{}",
        output.stderr
    );
    let local = tree.local();
    assert!(!local.join("x").exists() && !local.join("sub/x").exists());
    assert!(!tree.root.path().join("x").exists());
    assert_eq!(
        std::fs::read_link(local.join("sub/dest/jump")).expect("the link stays a link"),
        PathBuf::from("..")
    );
    assert_eq!(
        std::fs::read(local.join("sub/dest/good.txt")).expect("read"),
        b"good"
    );
    assert!(!output.stderr.contains('\u{1b}'), "{:?}", output.stderr);
    assert!(
        output.stderr.contains("skipped evil: unreadable_code"),
        "{}",
        output.stderr
    );
    let lines: Vec<serde_json::Value> = output
        .stdout
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).expect("one JSON line"))
        .collect();
    let statuses: Vec<&str> = lines
        .iter()
        .filter(|line| line["type"] == "entry")
        .map(|line| line["status"].as_str().expect("a status"))
        .collect();
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == "rejected")
            .count(),
        6
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == "written")
            .count(),
        2,
        "the good file and the link"
    );
    assert!(
        lines
            .iter()
            .all(|line| line["reason"] != "\u{1b}]0;pwn\u{7}\u{1b}[2J"),
        "no escape in the JSON"
    );
}

/// A put whose client sends unsafe names gets each one rejected with
/// `name_invalid`. The client sends a link to the parent of the
/// destination, then a file below that link. The link stays a link, and
/// the file is rejected. Nothing exists outside the destination, and
/// the good entry arrives. The test is its own IPC client, so it sends
/// the names that no local walk makes.
///
/// Falsification: follow links in `Folder::child`. The file `jump/x`
/// then lands outside the destination, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsafe_names_rejected_on_put() {
    let tree = Tree::start().await;
    std::fs::create_dir(tree.home().join("in")).expect("mkdir");
    let params = lptr_ipc::encode_body(&lptr_ipc::FilePutParams {
        point: tree.fixture.target_prefix(),
        path: "in/dest".to_string(),
        name: "dest".to_string(),
        overwrite: false,
        size: None,
        mode: 0o755,
        mtime: String::new(),
        network: None,
        recursive: true,
    })
    .expect("the params encode");
    let (mut reader, mut writer) = lptr::client::open_connection(tree.fixture.controllers[0].dir())
        .await
        .expect("the IPC socket must open");
    lptr::client::send_request(&mut writer, lptr_ipc::CMD_FILE_PUT, &params)
        .await
        .expect("the request goes out");
    let names: [&[u8]; 7] = [
        b"good.txt",
        b"../x",
        b"/lptr-escape-x",
        b"a/../../x",
        b"bad\0name",
        &[b'n'; 300],
        b"jump/x",
    ];
    let mut inputs = vec![
        lptr_ipc::FilePutInput::Entry {
            rel: Vec::new(),
            kind: "folder".to_string(),
            size: 0,
            mode: 0o755,
            mtime: "2026-01-02T03:04:05Z".to_string(),
            target: None,
        },
        // The link points to the parent of the destination. The file
        // `jump/x` then tries to leave through it.
        lptr_ipc::FilePutInput::Entry {
            rel: b"jump".to_vec(),
            kind: "link".to_string(),
            size: 2,
            mode: 0o777,
            mtime: "2026-01-02T03:04:05Z".to_string(),
            target: Some(b"..".to_vec()),
        },
    ];
    for rel in names {
        let data = b"payload".to_vec();
        inputs.push(lptr_ipc::FilePutInput::Entry {
            rel: rel.to_vec(),
            kind: "file".to_string(),
            size: data.len() as u64,
            mode: 0o644,
            mtime: "2026-01-02T03:04:05Z".to_string(),
            target: None,
        });
        inputs.push(lptr_ipc::FilePutInput::Chunk { data: data.clone() });
        inputs.push(lptr_ipc::FilePutInput::EntryEnd {
            rel: rel.to_vec(),
            sha256: Sha256::digest(&data).to_vec(),
        });
    }
    inputs.push(lptr_ipc::FilePutInput::Done {});
    let sender = tokio::spawn(async move {
        for input in inputs {
            let body = lptr_ipc::encode_body(&input).expect("the input encodes");
            lptr::client::send_input(&mut writer, body)
                .await
                .expect("the input goes out");
        }
        writer
    });
    let mut results = Vec::new();
    let written = loop {
        let message: lptr_ipc::ServerMsg =
            tokio::time::timeout(Duration::from_secs(60), lptr_ipc::read_msg(&mut reader))
                .await
                .expect("each message arrives inside the bound")
                .expect("each message reads");
        match message {
            lptr_ipc::ServerMsg::Update { body } => {
                match lptr_ipc::decode_body(&body).expect("the update decodes") {
                    lptr_ipc::FilePutUpdate::Ready {} => {}
                    lptr_ipc::FilePutUpdate::EntryResult {
                        rel,
                        status,
                        reason,
                    } => {
                        results.push((rel, status, reason));
                    }
                }
            }
            lptr_ipc::ServerMsg::Final {
                ok: true,
                result: Some(body),
                ..
            } => {
                break lptr_ipc::decode_body::<lptr_ipc::FileTreeWritten>(&body)
                    .expect("the result decodes");
            }
            other => panic!("a message out of order: {other:?}"),
        }
    };
    let _writer = sender.await.expect("the sender must not panic");
    assert_eq!(written.files, 1, "the good entry arrives");
    assert_eq!(written.rejected, 6, "six names are rejected");
    let rejected = results
        .iter()
        .filter(|(_, status, reason)| {
            status == "rejected" && reason.as_deref() == Some("name_invalid")
        })
        .count();
    assert_eq!(rejected, 6, "{results:?}");
    assert!(
        results
            .iter()
            .any(|(rel, status, _)| rel == b"jump/x" && status == "rejected"),
        "{results:?}"
    );
    assert_eq!(
        std::fs::read_link(tree.home().join("in/dest/jump")).expect("the link stays a link"),
        PathBuf::from("..")
    );
    let dest = tree.home().join("in/dest");
    assert_eq!(
        std::fs::read(dest.join("good.txt")).expect("read"),
        b"payload"
    );
    assert!(!tree.home().join("in/x").exists() && !tree.home().join("x").exists());
    assert!(!dest.join("a").exists());
    assert!(!Path::new("/lptr-escape-x").exists());
}

/// A tree of 10 000 small files arrives whole, by a put and by a get.
/// `--json` lists 10 000 file results with the status `written`.
///
/// Falsification: stop the walk after 1 000 entries. The JSON then
/// lists fewer results, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ten_thousand_files() {
    let tree = Tree::start().await;
    let dir = tree.home().join("many");
    for group in 0..10 {
        let folder = dir.join(format!("g{group}"));
        std::fs::create_dir_all(&folder).expect("mkdir");
        for index in 0..1000 {
            std::fs::write(
                folder.join(format!("f{index:04}")),
                format!("{group}-{index}"),
            )
            .expect("write");
        }
    }
    // The put half: a local tree of the same shape.
    std::fs::create_dir_all(tree.local().join("many")).expect("mkdir");
    for group in 0..10 {
        let folder = tree.local().join(format!("many/g{group}"));
        std::fs::create_dir_all(&folder).expect("mkdir");
        for index in 0..1000 {
            std::fs::write(
                folder.join(format!("f{index:04}")),
                format!("{group}-{index}"),
            )
            .expect("write");
        }
    }
    // A loaded host takes up to 100 s for one half.
    let bound = Duration::from_secs(240);
    let output = tree
        .file_within(
            bound,
            &[],
            &["put", "many", &tree.remote("up"), "-r", "--json"],
        )
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    let files_written = output
        .stdout
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice::<serde_json::Value>(line).expect("one JSON line"))
        .filter(|line| {
            line["type"] == "entry"
                && line["status"] == "written"
                && line["rel"].as_str().is_some_and(|rel| rel.contains("/f"))
        })
        .count();
    assert_eq!(files_written, 10_000, "the put JSON lists every file");
    assert_eq!(
        snapshot(&tree.home().join("up")),
        snapshot(&tree.local().join("many")),
        "the remote copy compares equal"
    );
    std::fs::remove_dir_all(tree.local().join("many")).expect("remove");

    let output = tree
        .file_within(
            bound,
            &[],
            &["get", &tree.remote("many"), "many", "-r", "--json"],
        )
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    let written = output
        .stdout
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice::<serde_json::Value>(line).expect("one JSON line"))
        .filter(|line| line["type"] == "entry" && line["status"] == "written")
        .count();
    assert_eq!(written, 10_000, "the JSON lists every file");
    let copy = tree.local().join("many");
    assert_eq!(
        std::fs::read(copy.join("g9/f0999")).expect("read"),
        b"9-999"
    );
    assert_eq!(snapshot(&copy).len(), 10_011, "every path arrived");
    assert_eq!(snapshot(&copy), snapshot(&dir), "the copy compares equal");
}

/// The recursive usage errors: a local folder without `-r` fails with
/// `not_a_file` and exit 1. `-` with `-r` is a usage error with exit 2
/// for `put` and for `get`.
///
/// Falsification: drop the check of `-` with `-r` for `get`. The command
/// then reads a tree to stdout, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn usage_errors() {
    let tree = Tree::start().await;
    std::fs::create_dir(tree.local().join("dir")).expect("mkdir");
    std::fs::create_dir(tree.home().join("dir")).expect("mkdir");
    let output = tree.file(&["put", "dir", &tree.remote("x")]).await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert!(output.stderr.contains("is not a file"), "{}", output.stderr);
    let output = tree.file(&["put", "-", &tree.remote("x"), "-r"]).await;
    assert_eq!(output.code, 2, "{}", output.stderr);
    let output = tree.file(&["get", &tree.remote("dir"), "-", "-r"]).await;
    assert_eq!(output.code, 2, "{}", output.stderr);
    assert!(output.stdout.is_empty());
}

/// A sparse file of 1 GiB with 1 MiB of data arrives whole. The size and
/// the hash match.
///
/// The case of a file above 4 GiB runs in the evidence run only.
///
/// Falsification: count the size of a read in 32 bits. The size then
/// wraps, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sparse_and_large() {
    use std::io::{Seek, SeekFrom, Write};
    let tree = Tree::start().await;
    let path = tree.home().join("sparse.bin");
    let mut file = std::fs::File::create(&path).expect("create");
    file.set_len(1024 * MIB).expect("the size must apply");
    file.seek(SeekFrom::Start(512 * MIB)).expect("seek");
    file.write_all(&vec![0x5a; MIB as usize]).expect("write");
    drop(file);
    let expected = sha_of(&path);
    // Under 8 busy processes, this get took up to 60 s. The bound is
    // three times that.
    let output = tree
        .file_within(
            Duration::from_secs(180),
            &[],
            &["get", &tree.remote("sparse.bin"), "copy.bin", "--json"],
        )
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    let copy = tree.local().join("copy.bin");
    assert_eq!(std::fs::metadata(&copy).expect("stat").len(), 1024 * MIB);
    assert_eq!(sha_of(&copy), expected, "the hash matches");
    let document = output.transfer_end();
    assert_eq!(document["size"], 1024 * MIB);
}

/// The names of a folder that end with the temporary suffix.
fn temporary_names(folder: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut folders = vec![folder.to_path_buf()];
    while let Some(folder) = folders.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() && !path.is_symlink() {
                folders.push(path.clone());
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".lptr-part") {
                found.push(name);
            }
        }
    }
    found
}

/// The mode bits of one path, without a follow of a link.
fn mode_of(path: &Path) -> u32 {
    std::fs::symlink_metadata(path).expect("stat").mode() & 0o7777
}

/// An empty tree arrives as its root folder, by a get and by a put. The
/// root takes the mode of the source root, also a mode without the
/// write bit of the owner.
///
/// Falsification: leave the root out of `TreeWriter::finish`. The root
/// then keeps the write bit of its creation, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_tree_and_root_mode() {
    let tree = Tree::start().await;
    let empty = tree.home().join("empty");
    std::fs::create_dir(&empty).expect("mkdir");
    std::fs::set_permissions(&empty, std::fs::Permissions::from_mode(0o500)).expect("chmod");
    let output = tree.file(&["get", &tree.remote("empty"), "-r"]).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    let local = tree.local().join("empty");
    assert!(local.is_dir(), "the empty root arrives");
    assert_eq!(mode_of(&local), 0o500, "the root keeps its mode");

    let source = tree.local().join("bare");
    std::fs::create_dir(&source).expect("mkdir");
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o510)).expect("chmod");
    let output = tree
        .file(&["put", "bare", &tree.remote("bare"), "-r"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    let remote = tree.home().join("bare");
    assert!(remote.is_dir(), "the empty root arrives");
    assert_eq!(mode_of(&remote), 0o510, "the root keeps its mode");
}

/// The temporary files of a tree write in one folder.
fn temporary_files(folder: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(folder)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|path| path.to_string_lossy().ends_with(".lptr-part"))
                .collect()
        })
        .unwrap_or_default()
}

/// A put client stops its input in the middle of a file. The write
/// ends at the end bound of the Service. The test lowers the bound to 2 s. The
/// Service closes the connection, and the Target deletes its temporary
/// file.
///
/// Falsification: let the relay wait for the client without a bound.
/// The connection then stays open past 30 s, and the test goes RED.
/// Let the relay wait the fixed 10 s in place of the set bound. The end
/// then comes after the allowance, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_put_client_ends_at_the_bound() {
    let tree = Tree::start().await;
    let bound = Duration::from_secs(2);
    tree.fixture.controllers[0]
        .daemon()
        .set_files_write_end_bound_for_test(bound);
    std::fs::create_dir(tree.home().join("in")).expect("mkdir");
    let params = lptr_ipc::encode_body(&lptr_ipc::FilePutParams {
        point: tree.fixture.target_prefix(),
        path: "in/dest".to_string(),
        name: "dest".to_string(),
        overwrite: false,
        size: None,
        mode: 0o755,
        mtime: String::new(),
        network: None,
        recursive: true,
    })
    .expect("the params encode");
    let (mut reader, mut writer) = lptr::client::open_connection(tree.fixture.controllers[0].dir())
        .await
        .expect("the IPC socket must open");
    lptr::client::send_request(&mut writer, lptr_ipc::CMD_FILE_PUT, &params)
        .await
        .expect("the request goes out");
    let time = "2026-01-02T03:04:05Z".to_string();
    // The root, one file of ten bytes, and three of its bytes. The
    // client then sends nothing more and keeps its connection.
    let inputs = [
        lptr_ipc::FilePutInput::Entry {
            rel: Vec::new(),
            kind: "folder".to_string(),
            size: 0,
            mode: 0o755,
            mtime: time.clone(),
            target: None,
        },
        lptr_ipc::FilePutInput::Entry {
            rel: b"big.bin".to_vec(),
            kind: "file".to_string(),
            size: 10,
            mode: 0o644,
            mtime: time,
            target: None,
        },
        lptr_ipc::FilePutInput::Chunk {
            data: b"abc".to_vec(),
        },
    ];
    for input in inputs {
        let body = lptr_ipc::encode_body(&input).expect("the input encodes");
        lptr::client::send_input(&mut writer, body)
            .await
            .expect("the input goes out");
    }
    let started = std::time::Instant::now();
    let dest = tree.home().join("in/dest");
    let mut seen = false;
    while started.elapsed() < Duration::from_millis(1500) {
        if !temporary_files(&dest).is_empty() {
            seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(seen, "the Target holds a temporary file before the bound");

    // Every message up to the end: the ready update, then the close.
    let mut messages = Vec::new();
    let end = loop {
        let read = tokio::time::timeout(
            Duration::from_secs(30),
            lptr_ipc::read_msg::<lptr_ipc::ServerMsg>(&mut reader),
        )
        .await
        .expect("the Service must end the write inside 30 s");
        match read {
            Ok(message) => messages.push(message),
            Err(error) => break error,
        }
    };
    let elapsed = started.elapsed();
    assert!(
        elapsed >= bound - Duration::from_millis(500),
        "the write ends at the bound, not before: {elapsed:?}"
    );
    // A scheduling allowance of 3 s covers a loaded host. The fixed
    // wait of 10 s of the other file commands lies well above it.
    assert!(
        elapsed < bound + Duration::from_secs(3),
        "the write ends at the set bound: {elapsed:?}"
    );
    assert!(
        matches!(messages.as_slice(), [lptr_ipc::ServerMsg::Update { .. }]),
        "only the ready update comes before the close: {messages:?} {end}"
    );
    let gone = std::time::Instant::now();
    while !temporary_files(&dest).is_empty() && gone.elapsed() < Duration::from_secs(5) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        temporary_files(&dest),
        Vec::<PathBuf>::new(),
        "no temporary file stays"
    );
    assert!(
        !dest.join("big.bin").exists(),
        "the file takes no final name"
    );
    drop(writer);
}

/// Wait until the Service holds its input and the Target holds its
/// writer.
///
/// The Target grants the credit of a file end before its writer takes
/// it. The two holds thus come in any order.
async fn wait_for_the_relay_hold(
    hold: &lptr_daemon::FilesInputHold,
    files: &lptr_daemon::FilesService,
) {
    tokio::time::timeout(Duration::from_secs(30), hold.held())
        .await
        .expect("the Service holds the input inside 30 s");
    let held = std::time::Instant::now();
    while !files.write_held() {
        assert!(
            held.elapsed() < Duration::from_secs(30),
            "the Target holds its writer at the chunk"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Release the held input once the Service dropped the stream.
///
/// The Target ended the stream, and the session task of the Service
/// dropped it. The send of the held input now fails for certain.
async fn release_after_the_stream_close(hold: &lptr_daemon::FilesInputHold) {
    tokio::time::timeout(Duration::from_secs(30), hold.closed())
        .await
        .expect("the Service drops the stream of the Target inside 30 s");
    hold.release();
}

/// A Target that finds a wrong hash answers its error and closes the
/// stream. A Service that still holds an input then fails its send.
/// The client still reads the error of the Target, not a lost
/// connection.
///
/// The Target holds its writer at the bytes of the file. The Service
/// holds the last entry before its send. The test releases the writer
/// under that hold. The Target then finds the wrong hash, answers its
/// error, and closes the stream. The test waits until the Service
/// dropped the stream, and only then releases the send. That send thus
/// fails for certain, on every schedule.
///
/// Falsification: answer the lost Session at once after a failed send
/// in `relay_tree_write`. The final then carries `session_lost`, and
/// the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_error_of_the_target_outlives_its_stream() {
    let tree = Tree::start().await;
    // The fifth input is the entry after the file end.
    let hold = tree.fixture.controllers[0]
        .daemon()
        .hold_files_input_for_test(5);
    tree.files().corrupt_received_chunk(1);
    tree.files().hold_write_at(3);
    std::fs::create_dir(tree.home().join("in")).expect("mkdir");
    let params = lptr_ipc::encode_body(&lptr_ipc::FilePutParams {
        point: tree.fixture.target_prefix(),
        path: "in/dest".to_string(),
        name: "dest".to_string(),
        overwrite: false,
        size: None,
        mode: 0o755,
        mtime: String::new(),
        network: None,
        recursive: true,
    })
    .expect("the params encode");
    let (mut reader, mut writer) = lptr::client::open_connection(tree.fixture.controllers[0].dir())
        .await
        .expect("the IPC socket must open");
    lptr::client::send_request(&mut writer, lptr_ipc::CMD_FILE_PUT, &params)
        .await
        .expect("the request goes out");
    let time = "2026-01-02T03:04:05Z".to_string();
    // The root, one file of three bytes, its end with the right hash,
    // and one more folder. The Target flips the first byte of the
    // chunk, so the end finds a wrong hash.
    let inputs = [
        lptr_ipc::FilePutInput::Entry {
            rel: Vec::new(),
            kind: "folder".to_string(),
            size: 0,
            mode: 0o755,
            mtime: time.clone(),
            target: None,
        },
        lptr_ipc::FilePutInput::Entry {
            rel: b"bad.txt".to_vec(),
            kind: "file".to_string(),
            size: 3,
            mode: 0o644,
            mtime: time.clone(),
            target: None,
        },
        lptr_ipc::FilePutInput::Chunk {
            data: b"abc".to_vec(),
        },
        lptr_ipc::FilePutInput::EntryEnd {
            rel: b"bad.txt".to_vec(),
            sha256: Sha256::digest(b"abc").to_vec(),
        },
        lptr_ipc::FilePutInput::Entry {
            rel: b"more".to_vec(),
            kind: "folder".to_string(),
            size: 0,
            mode: 0o755,
            mtime: time,
            target: None,
        },
    ];
    for input in inputs {
        let body = lptr_ipc::encode_body(&input).expect("the input encodes");
        lptr::client::send_input(&mut writer, body)
            .await
            .expect("the input goes out");
    }
    let files = Arc::clone(tree.files());
    wait_for_the_relay_hold(&hold, &files).await;
    // The Target writes the chunk, finds the wrong hash at the file
    // end, answers its error, and closes the stream. The Service drops
    // the stream before the held send goes.
    files.release_write();
    release_after_the_stream_close(&hold).await;
    let final_message = loop {
        let message = tokio::time::timeout(
            Duration::from_secs(30),
            lptr_ipc::read_msg::<lptr_ipc::ServerMsg>(&mut reader),
        )
        .await
        .expect("the Service must end the write inside 30 s")
        .expect("the Service answers before it closes");
        match message {
            lptr_ipc::ServerMsg::Update { .. } => continue,
            other => break other,
        }
    };
    let lptr_ipc::ServerMsg::Final {
        ok: false,
        error: Some(error),
        ..
    } = final_message
    else {
        panic!("the write ends with an error: {final_message:?}");
    };
    assert_eq!(
        error.code,
        lptr_ipc::ERR_HASH_MISMATCH,
        "the error of the Target, not the lost connection: {error:?}"
    );
    tree.files().corrupt_received_chunk(0);
    drop(writer);
}

/// A Target that writes a good file and then finds a message out of
/// order sends one burst. The burst is the result, the error, and the
/// close. A Service that still holds an input then fails its send.
/// The client still reads the result as an update and the error as
/// the final.
///
/// The Target holds its writer at the bytes of the good file. Two file
/// ends reach the Target while the writer holds. One is the good end.
/// The other names a file that is not open. The Service holds the last
/// entry before its send. The test releases the writer under that
/// hold and waits until the Service dropped the stream. Only then it
/// releases the send. That send thus fails for certain, on every
/// schedule.
///
/// Falsification: answer the lost Session for an entry result in
/// `relay_tree_write_early`. The update then goes missing, the final
/// carries `session_lost`, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_result_of_the_target_outlives_its_stream() {
    let tree = Tree::start().await;
    // The sixth input is the entry after the two file ends.
    let hold = tree.fixture.controllers[0]
        .daemon()
        .hold_files_input_for_test(6);
    tree.files().hold_write_at(3);
    std::fs::create_dir(tree.home().join("in")).expect("mkdir");
    let params = lptr_ipc::encode_body(&lptr_ipc::FilePutParams {
        point: tree.fixture.target_prefix(),
        path: "in/dest".to_string(),
        name: "dest".to_string(),
        overwrite: false,
        size: None,
        mode: 0o755,
        mtime: String::new(),
        network: None,
        recursive: true,
    })
    .expect("the params encode");
    let (mut reader, mut writer) = lptr::client::open_connection(tree.fixture.controllers[0].dir())
        .await
        .expect("the IPC socket must open");
    lptr::client::send_request(&mut writer, lptr_ipc::CMD_FILE_PUT, &params)
        .await
        .expect("the request goes out");
    let time = "2026-01-02T03:04:05Z".to_string();
    // The root, one file of three bytes with its right end, and one
    // more folder. Between them stands the end of a file that is not
    // open. The Target writes the file and then finds that end out of
    // order.
    let inputs = [
        lptr_ipc::FilePutInput::Entry {
            rel: Vec::new(),
            kind: "folder".to_string(),
            size: 0,
            mode: 0o755,
            mtime: time.clone(),
            target: None,
        },
        lptr_ipc::FilePutInput::Entry {
            rel: b"ok.txt".to_vec(),
            kind: "file".to_string(),
            size: 3,
            mode: 0o644,
            mtime: time.clone(),
            target: None,
        },
        lptr_ipc::FilePutInput::Chunk {
            data: b"abc".to_vec(),
        },
        lptr_ipc::FilePutInput::EntryEnd {
            rel: b"ok.txt".to_vec(),
            sha256: Sha256::digest(b"abc").to_vec(),
        },
        lptr_ipc::FilePutInput::EntryEnd {
            rel: b"ghost.txt".to_vec(),
            sha256: Sha256::digest(b"").to_vec(),
        },
        lptr_ipc::FilePutInput::Entry {
            rel: b"more".to_vec(),
            kind: "folder".to_string(),
            size: 0,
            mode: 0o755,
            mtime: time,
            target: None,
        },
    ];
    for input in inputs {
        let body = lptr_ipc::encode_body(&input).expect("the input encodes");
        lptr::client::send_input(&mut writer, body)
            .await
            .expect("the input goes out");
    }
    let files = Arc::clone(tree.files());
    wait_for_the_relay_hold(&hold, &files).await;
    // The Target writes the good file and finds the other end out of
    // order. It then sends its burst: the result, the error, and the
    // close. The Service drops the stream before the held send goes.
    files.release_write();
    release_after_the_stream_close(&hold).await;
    let mut results = Vec::new();
    let final_message = loop {
        let message = tokio::time::timeout(
            Duration::from_secs(30),
            lptr_ipc::read_msg::<lptr_ipc::ServerMsg>(&mut reader),
        )
        .await
        .expect("the Service must end the write inside 30 s")
        .expect("the Service answers before it closes");
        match message {
            lptr_ipc::ServerMsg::Update { body } => {
                let update: lptr_ipc::FilePutUpdate =
                    lptr_ipc::decode_body(&body).expect("the update decodes");
                if let lptr_ipc::FilePutUpdate::EntryResult { rel, status, .. } = update {
                    results.push((rel, status));
                }
            }
            other => break other,
        }
    };
    assert_eq!(
        results,
        vec![(b"ok.txt".to_vec(), "written".to_string())],
        "the result of the good file comes as an update before the final"
    );
    let lptr_ipc::ServerMsg::Final {
        ok: false,
        error: Some(error),
        ..
    } = final_message
    else {
        panic!("the write ends with an error: {final_message:?}");
    };
    assert_eq!(
        error.code,
        lptr_ipc::ERR_IO_ERROR,
        "the error of the Target, not the lost connection: {error:?}"
    );
    assert_eq!(
        std::fs::read(tree.home().join("in/dest/ok.txt")).expect("the good file exists"),
        b"abc",
        "the good file keeps its bytes"
    );
    drop(writer);
}

/// More skipped entries than one frame body holds are each listed, by a
/// get and by a put. The JSON end line counts all of them and the one
/// written file. The final counts of the Target match the records.
///
/// Falsification: keep only the skipped entries that fit one body. The
/// later entries then go missing, and the test goes RED. Change a final
/// count of the Target: the counts then differ from the records. The
/// command fails, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_skipped_entries() {
    let tree = Tree::start().await;
    let count = 600;
    let make = |folder: &Path| {
        std::fs::create_dir(folder).expect("mkdir");
        write_file(&folder.join("a.txt"), b"a", 0o644);
        for index in 0..count {
            let name = format!("{index:04}{}", "p".repeat(200));
            let path =
                std::ffi::CString::new(folder.join(name).into_os_string().into_encoded_bytes())
                    .expect("no NUL");
            // SAFETY: the pointer names a NUL-terminated path that lives
            // for the whole call.
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o644) }, 0);
        }
    };
    let skipped_of = |output: &Output| {
        let lines: Vec<serde_json::Value> = output
            .stdout
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).expect("one JSON line"))
            .collect();
        let listed = lines
            .iter()
            .filter(|line| line["type"] == "entry" && line["reason"] == "special_file")
            .count();
        let end = lines
            .iter()
            .find(|line| line["type"] == "end")
            .expect("an end line");
        let count_of = |key: &str| end[key].as_u64().expect("a count");
        (
            listed,
            count_of("skipped"),
            output.stderr.matches(": special_file").count(),
            count_of("files"),
        )
    };
    make(&tree.home().join("pipes"));
    let output = tree
        .file(&["get", &tree.remote("pipes"), "-r", "--json"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(skipped_of(&output), (count, count as u64, count, 1));
    std::fs::remove_dir_all(tree.local().join("pipes")).expect("remove");

    make(&tree.local().join("pipes"));
    let output = tree
        .file(&["put", "pipes", &tree.remote("up"), "-r", "--json"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(skipped_of(&output), (count, count as u64, count, 1));
}

/// A changed chunk of a tree ends the whole transfer with
/// `hash_mismatch`, by a get and by a put. The changed file has no
/// final name and no temporary file. A private folder of the source
/// stays private on the receiver, though the transfer never finished.
///
/// Falsification: drop the hash compare of `TreeWriter::file_end`. The
/// changed file then lands, and the test goes RED. Create the folders
/// with the default mode: the private folder then opens to others, and
/// the test goes RED too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn corrupt_chunk_ends_the_tree() {
    let tree = Tree::start().await;
    let make = |folder: &Path| {
        std::fs::create_dir_all(folder.join("private")).expect("mkdir");
        write_file(&folder.join("private/a.txt"), b"first", 0o644);
        write_file(&folder.join("private/b.txt"), b"second", 0o644);
        std::fs::set_permissions(
            folder.join("private"),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("chmod");
    };
    make(&tree.home().join("src"));
    // The chunk of `private/b.txt` is the second chunk of the walk.
    tree.files().corrupt_chunk(2);
    let output = tree.file(&["get", &tree.remote("src"), "-r"]).await;
    tree.files().corrupt_chunk(0);
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert!(
        output.stderr.contains("differs between the two ends"),
        "{}",
        output.stderr
    );
    let local = tree.local().join("src");
    assert_eq!(
        std::fs::read(local.join("private/a.txt")).expect("read"),
        b"first"
    );
    assert!(!local.join("private/b.txt").exists(), "no final name");
    assert!(temporary_names(&local).is_empty(), "no temporary file");
    assert_eq!(
        mode_of(&local.join("private")),
        0o700,
        "the folder stays private"
    );

    std::fs::remove_dir_all(&local).expect("remove");
    make(&local);
    tree.files().corrupt_received_chunk(2);
    let output = tree.file(&["put", "src", &tree.remote("up"), "-r"]).await;
    tree.files().corrupt_received_chunk(0);
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert!(
        output.stderr.contains("differs between the two ends"),
        "{}",
        output.stderr
    );
    let remote = tree.home().join("up");
    assert_eq!(
        std::fs::read(remote.join("private/a.txt")).expect("read"),
        b"first"
    );
    assert!(!remote.join("private/b.txt").exists(), "no final name");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !temporary_names(&remote).is_empty() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(temporary_names(&remote).is_empty(), "no temporary file");
    assert_eq!(
        mode_of(&remote.join("private")),
        0o700,
        "the folder stays private"
    );
}

/// A read error in the local walk of a put ends the command at once with
/// exit 1. The Target then deletes its temporary file.
///
/// Falsification: read the result of the walk only after the final
/// message in `run_put_tree`. The command then hangs, and the test goes
/// RED at the bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn put_walk_error_ends_at_once() {
    let tree = Tree::start().await;
    let source = tree.local().join("src");
    std::fs::create_dir(&source).expect("mkdir");
    write_file(&source.join("a.txt"), b"a", 0o644);
    write_file(&source.join("bad.bin"), &[3u8; 200_000], 0o644);
    let started = std::time::Instant::now();
    let output = tree
        .file_env(
            &[("LPTR_TEST_WALK_READ_ERROR", "bad.bin")],
            &["put", "src", &tree.remote("up"), "-r"],
        )
        .await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "the command ends at once: {:?}",
        started.elapsed()
    );
    assert!(output.stderr.contains("error 5"), "{}", output.stderr);
    let remote = tree.home().join("up");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !temporary_names(&remote).is_empty() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(temporary_names(&remote).is_empty(), "no temporary file");
    assert!(!remote.join("bad.bin").exists(), "no final name");
}

/// A sparse file of 5 GiB with 1 MiB of data arrives whole. The size and
/// the hash match, so sizes and offsets above 4 GiB hold.
///
/// Falsification: count the size of a read in 32 bits. The size then
/// wraps, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the 5 GiB copy writes 5 GiB of data and runs in the evidence run"]
async fn large_file_above_4_gib() {
    use std::io::{Seek, SeekFrom, Write};
    let tree = Tree::start().await;
    let path = tree.home().join("large.bin");
    let mut file = std::fs::File::create(&path).expect("create");
    file.set_len(5 * 1024 * MIB).expect("the size must apply");
    file.seek(SeekFrom::Start(4 * 1024 * MIB + 7))
        .expect("seek");
    file.write_all(&vec![0xa5; MIB as usize]).expect("write");
    drop(file);
    let expected = sha_of(&path);
    let bound = Duration::from_secs(1_200);
    let output = tree
        .file_within(
            bound,
            &[],
            &["get", &tree.remote("large.bin"), "copy.bin", "--json"],
        )
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    let copy = tree.local().join("copy.bin");
    assert_eq!(
        std::fs::metadata(&copy).expect("stat").len(),
        5 * 1024 * MIB
    );
    assert_eq!(sha_of(&copy), expected, "the hash matches");
    let document = output.transfer_end();
    assert_eq!(document["size"], 5 * 1024 * MIB);
}

/// The files of the progress test: the name and the size, in the order
/// of the walk.
const PROGRESS_FILES: [(&str, u64); 2] = [("a.bin", 24 * MIB), ("b.bin", 8 * MIB)];

/// Two files of one size, for the grouping of the events by `rel`.
const TWIN_FILES: [(&str, u64); 2] = [("x.bin", 8 * MIB), ("y.bin", 8 * MIB)];

/// Write the files of a tree into a new folder.
fn make_tree(folder: &Path, files: &[(&str, u64)]) {
    std::fs::create_dir(folder).expect("mkdir");
    for (fill, (name, size)) in (b'a'..).zip(files) {
        let len = usize::try_from(*size).expect("the size fits");
        std::fs::write(folder.join(name), vec![fill; len]).expect("write");
    }
}

/// The bound of one tree command on a pty.
const PTY_COMMAND_BOUND: Duration = Duration::from_secs(120);

/// Run one `lptr file` command with the three streams on a pty.
///
/// The answer is the exit status, the raw output, and the screen.
async fn file_on_pty(
    tree: &Tree,
    arguments: Vec<String>,
) -> (Option<std::process::ExitStatus>, String, String) {
    let dir = tree.fixture.controllers[0].dir().to_path_buf();
    tokio::task::spawn_blocking(move || {
        let mut all = vec!["file"];
        all.extend(arguments.iter().map(String::as_str));
        let mut client = common::pty::PtyClient::spawn(&dir, &all, &[], 120, 40);
        let status = client.wait_exit(PTY_COMMAND_BOUND);
        (status, client.raw_text(), client.screen_text())
    })
    .await
    .expect("the pty task must end")
}

/// Check the progress lines of a tree transfer on a pty.
///
/// Each draw shows the bytes, the total, the rate, and the time of one
/// file. The draws of a file come together, in the order of the walk.
/// The count starts again for each file and never passes its total.
/// The line of each file ends once. The screen then holds one row per
/// file with its full count and a rate.
fn check_tree_rows(raw: &str, screen: &str) {
    let draws = progress_draws(raw);
    let mut file = 0;
    let mut bytes = 0;
    for draw in &draws {
        let text = draw
            .strip_suffix("\x1b[K")
            .or_else(|| draw.strip_suffix("\x1b[K\n"))
            .unwrap_or_else(|| panic!("each draw erases the tail of the line: {draw:?}"));
        let (now, total, _, _) =
            progress_parts(text).unwrap_or_else(|| panic!("a progress line: {text:?}"));
        if PROGRESS_FILES
            .get(file)
            .is_some_and(|(_, size)| *size != total)
        {
            file += 1;
            bytes = 0;
        }
        assert!(
            PROGRESS_FILES
                .get(file)
                .is_some_and(|(_, size)| *size == total),
            "the draws of each file come in the order of the walk: {draws:?}"
        );
        assert!(
            now >= bytes && now <= total,
            "the count of a file starts again and stays within its total: {draws:?}"
        );
        bytes = now;
    }
    assert_eq!(
        file,
        PROGRESS_FILES.len() - 1,
        "each file has draws: {draws:?}"
    );
    assert_eq!(
        raw.matches('\n').count(),
        PROGRESS_FILES.len(),
        "the line of each file ends once: {raw:?}"
    );
    let rows: Vec<&str> = screen
        .lines()
        .filter(|row| row.contains(" bytes/s, "))
        .collect();
    assert_eq!(
        rows.len(),
        PROGRESS_FILES.len(),
        "the screen holds one progress row per file: {screen:?}"
    );
    for (row, (_, size)) in rows.iter().zip(PROGRESS_FILES) {
        check_full_row(row, size);
    }
}

/// Check the JSON lines of a tree transfer.
///
/// Each progress event names its file in `rel`. The events of each
/// file come before the entry line of that file. Their count starts
/// again for each file and never falls. The last event of a file has
/// its full count, a rate, and a time. The end line comes last. The
/// answer is the first and the last time of each file, for
/// [`check_clock_restarts`].
fn check_tree_events(output: &Output, files: &[(&str, u64)]) -> Vec<(f64, f64)> {
    let events = output.json_lines();
    let (end, lines) = events.split_last().expect("the output must hold the end");
    assert_eq!(end["type"], "end", "the end comes last: {events:?}");
    assert_eq!(end["files"], files.len(), "{end}");
    assert!(
        lines
            .iter()
            .all(|line| line["type"] == "progress" || line["type"] == "entry"),
        "only progress and entry lines come before the end: {events:?}"
    );
    assert!(
        lines
            .iter()
            .filter(|line| line["type"] == "progress")
            .all(|line| line["rel"].is_string()),
        "each progress event names its file: {events:?}"
    );
    let mut last_secs = Vec::new();
    for (name, size) in files.iter().copied() {
        let entry = lines
            .iter()
            .position(|line| line["type"] == "entry" && line["rel"] == name)
            .unwrap_or_else(|| panic!("{name} has an entry line: {events:?}"));
        assert_eq!(lines[entry]["status"], "written", "{events:?}");
        let progress: Vec<(usize, &serde_json::Value)> = lines
            .iter()
            .enumerate()
            .filter(|(_, line)| line["type"] == "progress" && line["rel"] == name)
            .collect();
        assert!(
            progress.len() >= 2,
            "{name} has progress events: {events:?}"
        );
        assert!(
            progress.iter().all(|(_, event)| event["total"] == size),
            "the events of {name} carry its size: {events:?}"
        );
        let mut bytes = 0;
        for (index, event) in &progress {
            assert!(
                *index < entry,
                "the progress of {name} comes before its entry: {events:?}"
            );
            let now = event["bytes"].as_u64().expect("the bytes must be a number");
            assert!(
                now >= bytes && now <= size,
                "the count of {name} starts again and never falls: {events:?}"
            );
            bytes = now;
        }
        let first = progress[0].1["secs"].as_f64().expect("the time");
        let last = progress[progress.len() - 1].1;
        check_last_progress(last, size);
        last_secs.push((first, last["secs"].as_f64().expect("the time")));
    }
    last_secs
}

/// Check that the clock of the events starts again for each file.
///
/// The first time of a file is below the last time of the file before
/// it. A shared clock would read above it.
fn check_clock_restarts(times: &[(f64, f64)]) {
    for two in times.windows(2) {
        assert!(
            two[1].0 < two[0].1,
            "the clock starts again for each file: {times:?}"
        );
    }
}

/// A tree transfer shows the progress of each file, for a put and for a
/// get.
///
/// The tree holds two files of 24 MiB and 8 MiB. With the streams on a
/// pty, each file has one line that is rewritten in place. The count
/// starts again for each file, and each line ends once. The screen
/// then holds one row per file with the full count. A second put meets
/// two existing files. Each skip line then starts a row of its own, and
/// no cut progress row stays. In a further put only the second file
/// exists, and the Target holds the first file. The row of the second
/// file is then on the screen before the refusal. The refusal takes
/// that row off, and the skip line starts a row of its own. A third
/// put meets a FIFO after a file. Its skip line also starts a row of
/// its own beside the full row. With `--json`, each progress event
/// names its file. The events of each file come before its entry line,
/// and the end line comes last. Two files of one size group by their
/// names.
///
/// Falsification: give the files of a tree put a hidden progress. The
/// pty then shows no row, and the test goes RED. Let the files of a
/// tree put share one progress. The count of the second file then
/// passes its total, and the test goes RED. Do the same for a tree get,
/// and the test goes RED. Let a skip line leave the progress row on
/// the terminal. The skip line then joins the progress row, and the
/// test goes RED. Leave the row of a refused file: the skip line joins
/// it, and the test goes RED. Drop `rel` from the event, and the test
/// goes RED. Drop the read of the queued steps before an answer. With
/// the steps held, an entry line then comes before the events of its
/// file, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn progress_of_each_file() {
    let tree = Tree::start().await;
    let source = tree.local().join("tree");
    make_tree(&source, &PROGRESS_FILES);
    let source_text = source.to_str().expect("UTF-8").to_string();

    // Step 1: a tree put on a pty.
    let (status, raw, screen) = file_on_pty(
        &tree,
        vec![
            "put".into(),
            "-r".into(),
            source_text.clone(),
            tree.remote("~"),
        ],
    )
    .await;
    assert!(
        status.is_some_and(|status| status.success()),
        "the put on a pty exits 0: {status:?} {raw:?}"
    );
    check_tree_rows(&raw, &screen);
    for (name, _) in PROGRESS_FILES {
        assert_eq!(
            sha_of(&tree.home().join("tree").join(name)),
            sha_of(&source.join(name)),
            "{name} arrives"
        );
    }

    // Step 2: the same put meets the two files.
    let (status, raw, screen) = file_on_pty(
        &tree,
        vec![
            "put".into(),
            "-r".into(),
            source_text.clone(),
            tree.remote("~"),
        ],
    )
    .await;
    assert_eq!(
        status.and_then(|status| status.code()),
        Some(1),
        "a conflict exits 1: {raw:?}"
    );
    for (name, _) in PROGRESS_FILES {
        let skip = format!("skipped {name}: exists");
        let rows: Vec<&str> = screen.lines().filter(|row| row.contains(&skip)).collect();
        assert_eq!(rows.len(), 1, "{name} is listed once: {screen:?}");
        assert!(
            rows[0].starts_with(&skip),
            "the skip line starts a row of its own: {screen:?}"
        );
    }
    // The row of a refused file leaves the terminal. A row that stays
    // belongs to a file that went out in full before its answer.
    for row in screen.lines().filter(|row| row.contains(" bytes/s, ")) {
        let (bytes, total, _, _) =
            progress_parts(row.trim_end()).unwrap_or_else(|| panic!("a progress row: {screen:?}"));
        assert_eq!(bytes, total, "no cut progress row stays: {screen:?}");
    }

    // Step 2b: only the second file exists. The Target holds the first
    // file at its last byte. The chunks of the second file thus go out
    // before the Target refuses it, and its row shows.
    let (second, second_size) = PROGRESS_FILES[1];
    std::fs::create_dir_all(tree.home().join("held/tree")).expect("mkdir");
    std::fs::write(tree.home().join("held/tree").join(second), b"old").expect("write");
    tree.files().hold_write_at(PROGRESS_FILES[0].1);
    let files = Arc::clone(tree.files());
    let dir = tree.fixture.controllers[0].dir().to_path_buf();
    let destination = tree.remote("held");
    let (status, raw, screen) = tokio::task::spawn_blocking(move || {
        let all = [
            "file",
            "put",
            "-r",
            source_text.as_str(),
            destination.as_str(),
        ];
        let mut client = common::pty::PtyClient::spawn(&dir, &all, &[], 120, 40);
        let row = format!("/{second_size} bytes");
        assert!(
            client.wait_text(&row, PTY_COMMAND_BOUND),
            "the row of the second file shows while the Target holds: {:?}",
            client.raw_text()
        );
        assert!(
            common::holders::wait_until(PTY_COMMAND_BOUND, || files.write_held()),
            "the Target holds the first file"
        );
        files.release_write();
        let status = client.wait_exit(PTY_COMMAND_BOUND);
        (status, client.raw_text(), client.screen_text())
    })
    .await
    .expect("the pty task must end");
    assert_eq!(
        status.and_then(|status| status.code()),
        Some(1),
        "a conflict exits 1: {raw:?}"
    );
    let skip = format!("skipped {second}: exists");
    let rows: Vec<&str> = screen.lines().filter(|row| row.contains(&skip)).collect();
    assert_eq!(rows.len(), 1, "{second} is listed once: {screen:?}");
    assert!(
        rows[0].starts_with(&skip),
        "the skip line starts a row of its own: {screen:?}"
    );
    let rows: Vec<&str> = screen
        .lines()
        .filter(|row| row.contains(" bytes/s, "))
        .collect();
    assert_eq!(
        rows.len(),
        1,
        "the row of the refused file leaves the screen: {screen:?}"
    );
    check_full_row(rows[0], PROGRESS_FILES[0].1);

    // Step 3: a tree whose second entry is a FIFO. The walk meets it
    // while the last bytes of the file are on the way.
    let mixed = tree.local().join("mixed");
    std::fs::create_dir(&mixed).expect("mkdir");
    let (name, size) = PROGRESS_FILES[0];
    let len = usize::try_from(size).expect("the size fits");
    std::fs::write(mixed.join(name), vec![b'm'; len]).expect("write");
    let fifo = std::ffi::CString::new(mixed.join("b.pipe").into_os_string().into_encoded_bytes())
        .expect("no NUL");
    // SAFETY: the pointer names a NUL-terminated path that lives for the
    // whole call.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
    let (status, raw, screen) = file_on_pty(
        &tree,
        vec![
            "put".into(),
            "-r".into(),
            mixed.to_str().expect("UTF-8").to_string(),
            tree.remote("~"),
        ],
    )
    .await;
    assert!(
        status.is_some_and(|status| status.success()),
        "a skipped FIFO exits 0: {status:?} {raw:?}"
    );
    let skip = "skipped b.pipe: special_file";
    assert!(
        screen.lines().any(|row| row.starts_with(skip)),
        "the skip line starts a row of its own: {screen:?}"
    );
    let rows: Vec<&str> = screen
        .lines()
        .filter(|row| row.contains(" bytes/s, "))
        .collect();
    assert_eq!(rows.len(), 1, "one progress row: {screen:?}");
    check_full_row(rows[0], size);

    // Step 4: a tree put with `--json`.
    std::fs::create_dir(tree.home().join("json")).expect("mkdir");
    let output = tree
        .file(&["put", "-r", "tree", &tree.remote("json"), "--json"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert!(output.stderr.is_empty(), "{}", output.stderr);
    check_clock_restarts(&check_tree_events(&output, &PROGRESS_FILES));

    // Step 4b: the same put with the steps held until the first
    // answer. The answer loop then meets every step of the first file
    // at its answer. Only the read of the queued steps keeps the events
    // before the entry line. The loop applies those steps in one burst,
    // so the clock of the first file reads near zero. The clock thus has
    // no observation here.
    std::fs::create_dir(tree.home().join("held-steps")).expect("mkdir");
    let output = tree
        .file_env(
            &[(lptr::client::PUT_TREE_HOLD_STEPS_VAR, "1")],
            &["put", "-r", "tree", &tree.remote("held-steps"), "--json"],
        )
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert!(output.stderr.is_empty(), "{}", output.stderr);
    check_tree_events(&output, &PROGRESS_FILES);

    // Step 5: a tree get on a pty.
    let back = tree.local().join("back");
    std::fs::create_dir(&back).expect("mkdir");
    let (status, raw, screen) = file_on_pty(
        &tree,
        vec![
            "get".into(),
            "-r".into(),
            tree.remote("tree"),
            back.to_str().expect("UTF-8").to_string(),
        ],
    )
    .await;
    assert!(
        status.is_some_and(|status| status.success()),
        "the get on a pty exits 0: {status:?} {raw:?}"
    );
    check_tree_rows(&raw, &screen);

    // Step 6: a tree get with `--json`.
    let output = tree
        .file(&["get", "-r", &tree.remote("tree"), "copy", "--json"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert!(output.stderr.is_empty(), "{}", output.stderr);
    check_clock_restarts(&check_tree_events(&output, &PROGRESS_FILES));
    for (name, _) in PROGRESS_FILES {
        let expected = sha_of(&source.join(name));
        assert_eq!(sha_of(&back.join("tree").join(name)), expected);
        assert_eq!(sha_of(&tree.local().join("copy").join(name)), expected);
    }

    // Step 7: two files of one size, with `--json`. The events group by
    // their names, for a put and for a get.
    make_tree(&tree.local().join("twins"), &TWIN_FILES);
    let output = tree
        .file(&["put", "-r", "twins", &tree.remote("~"), "--json"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    check_clock_restarts(&check_tree_events(&output, &TWIN_FILES));
    let output = tree
        .file(&["get", "-r", &tree.remote("twins"), "twins-back", "--json"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    check_clock_restarts(&check_tree_events(&output, &TWIN_FILES));
    for (name, _) in TWIN_FILES {
        assert_eq!(
            sha_of(&tree.local().join("twins-back").join(name)),
            sha_of(&tree.local().join("twins").join(name)),
            "{name} comes back"
        );
    }
}
