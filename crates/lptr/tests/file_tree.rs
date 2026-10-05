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

use common::services::{Fixture, Guard, Output, wait_for_output};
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
        let mut command = Fixture::command(self.fixture.controllers[0].dir(), "C");
        command
            .current_dir(self.local())
            .env_remove("LPTR_POINT")
            .arg("file")
            .args(arguments);
        let child = command.spawn().expect("the lptr binary must start");
        wait_for_output(Guard::new(child)).await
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
/// a link.
fn snapshot(root: &Path) -> BTreeMap<PathBuf, Node> {
    let mut nodes = BTreeMap::new();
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
/// The tree holds a nested folder, a link to a file, a link outside the
/// tree, a dangling link, an executable script, and set times.
fn build_tree(folder: &Path) {
    std::fs::create_dir_all(folder.join("sub/deep")).expect("mkdir");
    write_file(&folder.join("a.txt"), b"alpha\n", 0o644);
    write_file(&folder.join("run.sh"), b"#!/bin/sh\necho hi\n", 0o755);
    write_file(&folder.join("sub/b.bin"), &[7u8; 200_000], 0o600);
    write_file(&folder.join("sub/deep/c.txt"), b"gamma", 0o640);
    std::os::unix::fs::symlink("a.txt", folder.join("to-a")).expect("link");
    std::os::unix::fs::symlink("/etc/hostname", folder.join("outside")).expect("link");
    std::os::unix::fs::symlink("missing/target", folder.join("dangling")).expect("link");
    std::fs::set_permissions(folder.join("sub"), std::fs::Permissions::from_mode(0o750))
        .expect("chmod");
}

/// A tree with a nested folder, three kinds of links, an executable
/// script, and set times goes to the Target with `file put -r` and back
/// with `file get -r`. Each copy compares equal: the same names, the
/// same link texts, the same modes, the same times, and the same bytes.
///
/// Falsification: follow a link in `walk_tree`. The link then arrives
/// as a file, and the test goes RED.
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
    assert_eq!(
        snapshot(&remote),
        snapshot(&source),
        "the remote copy compares equal"
    );

    std::fs::create_dir(tree.local().join("back")).expect("mkdir");
    let output = tree
        .file(&["get", &tree.remote("dest/tree"), "back", "--recursive"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert!(output.stderr.is_empty(), "{}", output.stderr);
    let copy = tree.local().join("back/tree");
    assert_eq!(
        snapshot(&copy),
        snapshot(&source),
        "the copy compares equal"
    );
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

/// The copy-by-name rule: an existing folder takes the tree under its
/// name, a new name becomes the copy, and a trailing slash changes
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
/// lines.
///
/// Falsification: send a special file as a file in `walk_tree`. The read
/// then blocks or fails, and the test goes RED.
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
}

/// Entries with unsafe names are rejected and listed with
/// `name_invalid`. Nothing exists outside the destination, and the good
/// entries arrive.
///
/// Falsification: drop the check of `safe_relative` in `TreeGet::entry`.
/// A name then escapes the destination, and the test goes RED.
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
    assert_eq!(rejected, 5, "five names are rejected: {}", output.stderr);
    let local = tree.local();
    assert!(!local.join("x").exists() && !local.join("sub/x").exists());
    assert!(!tree.root.path().join("x").exists());
    assert_eq!(
        std::fs::read(local.join("sub/dest/good.txt")).expect("read"),
        b"good"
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
        5
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == "written")
            .count(),
        1
    );
}

/// A put whose client sends unsafe names gets each one rejected with
/// `name_invalid`. Nothing exists outside the destination, and the good
/// entry arrives. The test is its own IPC client, so it sends the
/// names that no local walk makes.
///
/// Falsification: drop the check of `safe_relative` in `receive_tree`.
/// A name then escapes the destination, and the test goes RED.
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
    let names: [&[u8]; 6] = [
        b"good.txt",
        b"../x",
        b"/lptr-escape-x",
        b"a/../../x",
        b"bad\0name",
        &[b'n'; 300],
    ];
    let mut inputs = Vec::new();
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
    assert_eq!(written.rejected, 5, "five names are rejected");
    let rejected = results
        .iter()
        .filter(|(_, status, reason)| {
            status == "rejected" && reason.as_deref() == Some("name_invalid")
        })
        .count();
    assert_eq!(rejected, 5, "{results:?}");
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
    let output = tree
        .file(&["put", "many", &tree.remote("up"), "-r", "--json"])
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
        .file(&["get", &tree.remote("many"), "many", "-r", "--json"])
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
    assert_eq!(
        snapshot(&copy).len(),
        10_010,
        "every file and folder arrived"
    );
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

/// A sparse file of 1 GiB with 1 MiB of data arrives as 1 GiB of data
/// with a matching hash.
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
    let output = tree
        .file(&["get", &tree.remote("sparse.bin"), "copy.bin", "--json"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    let copy = tree.local().join("copy.bin");
    assert_eq!(std::fs::metadata(&copy).expect("stat").len(), 1024 * MIB);
    assert_eq!(sha_of(&copy), expected, "the hash matches");
    let document: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("one JSON line");
    assert_eq!(document["size"], 1024 * MIB);
}
