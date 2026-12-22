//! The `file` commands: browse, read, and write the files of a Point.
//!
//! A remote argument takes the colon rule of
//! [`lptr::defaults::split_remote`]. The Service opens one `files`
//! stream per command. `file ls` reads the listing in parts and sorts it
//! here, with the folders first. `file stat` reads one answer. `file
//! cat` and `file get` read the chunks of one file. `file get` writes
//! them under a hidden temporary name, compares the hash, and renames.
//! `file put` sends a local file or stdin, and the Target writes it the
//! same way. `file mkdir`, `file touch`, `file mv`, and `file rm` send
//! one request each and print the absolute paths of the answer. `file
//! terminal` checks the folder with a stat, then starts a terminal
//! session in it.

use std::cmp::Ordering;
use std::io::{IsTerminal, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use lptr_cap_files::fs::parse_time;
use lptr_ipc::{
    CMD_FILE_CAT, CMD_FILE_GET, CMD_FILE_LS, CMD_FILE_MKDIR, CMD_FILE_MV, CMD_FILE_PUT,
    CMD_FILE_RM, CMD_FILE_STAT, CMD_FILE_TOUCH, ERR_EXISTS, ERR_HASH_MISMATCH, ERR_NAME_INVALID,
    ERR_NOT_A_FILE, ERR_NOT_A_FOLDER, ERR_NOT_FOUND, ERR_SPECIAL_FILE, FILE_ARG_PATH, FileEntry,
    FileLsParams, FileLsResult, FileLsUpdate, FileManageResult, FileMvParams, FilePathParams,
    FilePutInput, FilePutParams, FilePutResult, FilePutUpdate, FileReadParams, FileReadResult,
    FileReadUpdate, FileRmParams, FileRmUpdate, FileStatParams, FileStatResult, FileTreeResult,
    FileTreeWritten, IpcError, MAX_PUT_INPUT_DATA,
};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;

use lptr_cap_files::files_msg::{EntryKind, FilesMsg};
use lptr_cap_files::tree::{STATUS_REJECTED, STATUS_SKIPPED, STATUS_WRITTEN, TreeWriter};

use lptr::client::{self, ClientError, StoppableEnd, StreamEnd};
use lptr::i18n::Catalog;
use lptr::output::{print_line, print_lines};
use lptr::text::{COLUMN_GAP, pad_to, visible_one_line, width_of};

/// The sort keys of `file ls`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum SortKey {
    /// The name, without regard to case.
    #[default]
    Name,
    /// The modification time, oldest first.
    Modified,
    /// The size, smallest first.
    Size,
    /// The kind: folder, file, link, other.
    Kind,
}

/// The options of one `file ls` command.
#[derive(Debug, Clone)]
pub struct LsArgs {
    /// The Point: a prefix or a full Device ID.
    pub point: String,
    /// The network of the Session, when the person named one.
    pub network: Option<String>,
    /// The path on the Point.
    pub path: String,
    /// The sort key.
    pub sort: SortKey,
    /// Whether the order inside each group is reversed.
    pub reverse: bool,
    /// Whether the hidden entries show.
    pub all: bool,
    /// Whether the output is one JSON document.
    pub json: bool,
}

/// Run `file ls` and print the listing.
pub async fn run_ls(cat: &Catalog, data_dir: &Path, args: LsArgs) -> Result<(), ClientError> {
    let params = lptr_ipc::encode_body(&FileLsParams {
        point: args.point.clone(),
        path: args.path.clone(),
        all: args.all,
        network: args.network.clone(),
    })
    .map_err(|error| ClientError::Protocol(error.to_string()))?;
    let mut entries = Vec::new();
    let end = client::call_stream(
        data_dir,
        CMD_FILE_LS,
        &params,
        |body| {
            let update: FileLsUpdate = lptr_ipc::decode_body(body)
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
            entries.extend(update.entries);
            Ok(())
        },
        None,
    )
    .await?;
    let StreamEnd::Final(Some(body)) = end else {
        return Err(ClientError::Protocol(
            "the listing has no final".to_string(),
        ));
    };
    let result: FileLsResult =
        lptr_ipc::decode_body(&body).map_err(|error| ClientError::Protocol(error.to_string()))?;
    sort_entries(&mut entries, args.sort, args.reverse);
    if args.json {
        print_line(ls_json(&result, &entries));
    } else {
        // The table goes out line by line. A reader that leaves early
        // ends the output quietly.
        print_lines(ls_table(cat, &entries, args.all));
    }
    Ok(())
}

/// Run `file stat` and print the answer.
pub async fn run_stat(
    cat: &Catalog,
    data_dir: &Path,
    point: String,
    network: Option<String>,
    path: String,
    json: bool,
) -> Result<(), ClientError> {
    let result = stat_call(data_dir, point, network, path).await?;
    if json {
        print_line(stat_json(&result));
    } else {
        print_lines(stat_lines(cat, &result));
    }
    Ok(())
}

/// Send one stat request and decode its answer.
async fn stat_call(
    data_dir: &Path,
    point: String,
    network: Option<String>,
    path: String,
) -> Result<FileStatResult, ClientError> {
    let params = lptr_ipc::encode_body(&FileStatParams {
        point,
        path,
        network,
    })
    .map_err(|error| ClientError::Protocol(error.to_string()))?;
    let body = client::call_with_params(data_dir, CMD_FILE_STAT, &params)
        .await?
        .ok_or_else(|| ClientError::Protocol("the stat has no result".to_string()))?;
    lptr_ipc::decode_body(&body).map_err(|error| ClientError::Protocol(error.to_string()))
}

/// The most links that `file terminal` follows, as Linux does.
const MAX_FOLLOWED_LINKS: usize = 40;

/// The absolute path of a remote folder, for `file terminal`.
///
/// A stat resolves the path on the Point. A link is followed: each link
/// takes one more stat of its target, as `cd` does. A link to a folder
/// passes with the absolute path of the link as named. A missing path,
/// a broken link, and a loop of links give `not_found`. A file or a
/// special file gives `not_a_folder`. Each error names the path as
/// named. No terminal session exists before this check passes. A path
/// that is no UTF-8 gives `name_invalid`, because a session takes a
/// text.
pub async fn terminal_folder(
    data_dir: &Path,
    point: String,
    network: Option<String>,
    path: String,
) -> Result<String, ClientError> {
    let named = stat_call(data_dir, point.clone(), network.clone(), path).await?;
    let shown = PathBuf::from(std::ffi::OsStr::from_bytes(&named.path));
    // The session starts at the path as named, so the path stays.
    let named_path = named.path.clone();
    let mut current = named;
    for _ in 0..MAX_FOLLOWED_LINKS {
        if current.kind != "link" {
            break;
        }
        let Some(target) = current.target.take() else {
            return Err(local_error(ERR_NOT_FOUND, &shown));
        };
        // A relative target starts at the folder of its link.
        let link = PathBuf::from(std::ffi::OsStr::from_bytes(&current.path));
        let target = PathBuf::from(std::ffi::OsStr::from_bytes(&target));
        let next = link.parent().unwrap_or(Path::new("/")).join(target);
        let next = next
            .into_os_string()
            .into_string()
            .map_err(|_| local_error(ERR_NAME_INVALID, &shown))?;
        current = match stat_call(data_dir, point.clone(), network.clone(), next).await {
            Ok(next) => next,
            Err(ClientError::IpcError(error)) if error.code == ERR_NOT_FOUND => {
                return Err(local_error(ERR_NOT_FOUND, &shown));
            }
            Err(error) => return Err(error),
        };
    }
    match current.kind.as_str() {
        "folder" => {}
        "link" => return Err(local_error(ERR_NOT_FOUND, &shown)),
        _ => return Err(local_error(ERR_NOT_A_FOLDER, &shown)),
    }
    String::from_utf8(named_path).map_err(|_| local_error(ERR_NAME_INVALID, &shown))
}

/// The options of one `file mv` command.
#[derive(Debug, Clone)]
pub struct MvArgs {
    /// The Point of both paths: a prefix or a full Device ID.
    pub point: String,
    /// The network of the Session, when the person named one.
    pub network: Option<String>,
    /// The path that moves.
    pub from: String,
    /// The new path.
    pub to: String,
    /// Whether an existing `to` is replaced.
    pub overwrite: bool,
    /// Whether the command prints the plan and changes nothing.
    pub dry_run: bool,
    /// Whether the output is one JSON document.
    pub json: bool,
}

/// The options of one `file rm` command.
#[derive(Debug, Clone)]
pub struct RmArgs {
    /// The Point: a prefix or a full Device ID.
    pub point: String,
    /// The network of the Session, when the person named one.
    pub network: Option<String>,
    /// The path to remove. The caller refuses an empty path.
    pub path: String,
    /// Whether a folder goes with its content.
    pub recursive: bool,
    /// Whether the command prints the plan and changes nothing.
    pub dry_run: bool,
    /// Whether the output is one JSON document.
    pub json: bool,
}

/// Send one manage request and decode its result.
async fn manage_call(
    data_dir: &Path,
    cmd: &str,
    params: Result<Vec<u8>, lptr_ipc::CodecError>,
) -> Result<FileManageResult, ClientError> {
    let params = params.map_err(|error| ClientError::Protocol(error.to_string()))?;
    let body = client::call_with_params(data_dir, cmd, &params)
        .await?
        .ok_or_else(|| ClientError::Protocol("the manage command has no result".to_string()))?;
    lptr_ipc::decode_body(&body).map_err(|error| ClientError::Protocol(error.to_string()))
}

/// Run `file mkdir` or `file touch` and print the absolute path.
///
/// `touch` is true for `file touch`.
pub async fn run_mkdir_touch(
    cat: &Catalog,
    data_dir: &Path,
    touch: bool,
    point: String,
    network: Option<String>,
    path: String,
    json: bool,
) -> Result<(), ClientError> {
    let cmd = if touch {
        CMD_FILE_TOUCH
    } else {
        CMD_FILE_MKDIR
    };
    let params = lptr_ipc::encode_body(&FilePathParams {
        point,
        path,
        network,
    });
    let result = manage_call(data_dir, cmd, params).await?;
    print_manage(cat, &result, json, "")
}

/// Run `file mv` and print the two absolute paths, or the plan.
pub async fn run_mv(cat: &Catalog, data_dir: &Path, args: MvArgs) -> Result<(), ClientError> {
    let params = lptr_ipc::encode_body(&FileMvParams {
        point: args.point,
        from: args.from,
        to: args.to,
        overwrite: args.overwrite,
        dry_run: args.dry_run,
        network: args.network,
    });
    let result = manage_call(data_dir, CMD_FILE_MV, params).await?;
    print_manage(cat, &result, args.json, "msg-file-plan-move")
}

/// How a `file rm` ended without an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RmEnd {
    /// The path went, or the plan is printed.
    Done,
    /// The person pressed Ctrl-C, and the removal stopped. The count is
    /// printed when it arrived, and the code is 1.
    Stopped,
    /// The removal ended, but the walk left a skipped entry. The skipped
    /// entries and the count are printed, and the code is 1.
    Partial,
}

/// The longest wait for the count of a stopped removal.
const REMOVAL_STOP_WAIT: Duration = Duration::from_secs(5);

/// Run `file rm` and print the removed path and count, or the plan.
///
/// A removal waits with no fixed limit after the Target starts it. The
/// first Ctrl-C asks the Target to stop before its next entry. The
/// command then prints the count of the removed paths on stderr. It
/// waits at most 5 s for that count. A second Ctrl-C ends the command
/// at once, and the closed stream stops the Target too.
///
/// A result that arrives after the first Ctrl-C counts as stopped. This
/// holds also when the Target ended its walk before the stop came.
pub async fn run_rm(cat: &Catalog, data_dir: &Path, args: RmArgs) -> Result<RmEnd, ClientError> {
    let params = lptr_ipc::encode_body(&FileRmParams {
        point: args.point,
        path: args.path,
        recursive: args.recursive,
        dry_run: args.dry_run,
        network: args.network,
    });
    if args.dry_run {
        let result = manage_call(data_dir, CMD_FILE_RM, params).await?;
        print_manage(cat, &result, args.json, "msg-file-plan-remove")?;
        return Ok(RmEnd::Done);
    }
    let params = params.map_err(|error| ClientError::Protocol(error.to_string()))?;
    // The second Ctrl-C does not wait for the count.
    let (interrupt, stop_rx) = on_interrupt(|| std::process::exit(EXIT_INTERRUPTED));
    let mut partial = false;
    let end = client::call_stream_stoppable(
        data_dir,
        CMD_FILE_RM,
        &params,
        |body| {
            let update: FileRmUpdate = lptr_ipc::decode_body(body)
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
            if let FileRmUpdate::Skipped { rel, reason } = update {
                partial = true;
                print_rm_skipped(cat, &rel, &reason, args.json);
            }
            Ok(())
        },
        stop_rx,
        REMOVAL_STOP_WAIT,
    )
    .await;
    interrupt.abort();
    let StoppableEnd { end, stop_sent } = end?;
    let body = match end {
        StreamEnd::Final(Some(body)) => body,
        StreamEnd::Stopped => {
            if args.json {
                print_line(serde_json::json!({ "type": "removed", "stopped": true }));
            } else {
                eprintln!("{}", cat.get("msg-file-rm-stopped-no-count"));
            }
            return Ok(RmEnd::Stopped);
        }
        StreamEnd::Final(None) => {
            return Err(ClientError::Protocol(
                "the removal has no result".to_string(),
            ));
        }
    };
    let result: FileManageResult =
        lptr_ipc::decode_body(&body).map_err(|error| ClientError::Protocol(error.to_string()))?;
    match &result {
        FileManageResult::Removed {
            path,
            count,
            stopped,
        } if *stopped || stop_sent => {
            if args.json {
                print_line(manage_json(&FileManageResult::Removed {
                    path: path.clone(),
                    count: *count,
                    stopped: true,
                }));
            } else {
                eprintln!(
                    "{}",
                    cat.get2(
                        "msg-file-rm-stopped",
                        "path",
                        &visible_bytes(path),
                        "count",
                        &count.to_string(),
                    )
                );
            }
            Ok(RmEnd::Stopped)
        }
        FileManageResult::Removed { .. } => {
            print_manage(cat, &result, args.json, "msg-file-plan-remove")?;
            Ok(if partial { RmEnd::Partial } else { RmEnd::Done })
        }
        _ => Err(ClientError::Protocol(
            "a removal answered no removal".to_string(),
        )),
    }
}

/// Print one entry that a removal left.
///
/// The line goes to stderr, as the skipped line of a tree transfer.
/// With `--json` the entry is one JSON line on stdout.
fn print_rm_skipped(cat: &Catalog, rel: &[u8], reason: &str, json: bool) {
    let reason = reason_text(reason);
    if json {
        let mut object = serde_json::Map::new();
        object.insert("type".into(), "skipped".into());
        put_bytes(&mut object, "rel", rel);
        object.insert("reason".into(), reason.into());
        print_line(serde_json::Value::Object(object));
    } else {
        eprintln!(
            "{}",
            cat.get3(
                "msg-file-tree-skipped",
                "status",
                STATUS_SKIPPED,
                "rel",
                &visible_bytes(rel),
                "reason",
                reason,
            )
        );
    }
}

/// The exit code of a command that Ctrl-C ended.
const EXIT_INTERRUPTED: i32 = 130;

/// Print the result of one manage command.
///
/// `plan_key` names the line of each planned path. Every path is the
/// absolute path on the Point. A path that is no UTF-8 prints with
/// escapes, and the JSON adds its bytes.
fn print_manage(
    cat: &Catalog,
    result: &FileManageResult,
    json: bool,
    plan_key: &str,
) -> Result<(), ClientError> {
    if json {
        print_line(manage_json(result));
        return Ok(());
    }
    match result {
        FileManageResult::Done {
            path: Some(path), ..
        } => print_line(visible_bytes(path)),
        FileManageResult::Done {
            from: Some(from),
            to: Some(to),
            ..
        } => print_line(cat.get2(
            "msg-file-moved",
            "from",
            &visible_bytes(from),
            "to",
            &visible_bytes(to),
        )),
        FileManageResult::Done { .. } => {
            return Err(ClientError::Protocol(
                "a manage result without a path".to_string(),
            ));
        }
        FileManageResult::Removed { path, count, .. } => print_line(cat.get2(
            "msg-file-removed",
            "path",
            &visible_bytes(path),
            "count",
            &count.to_string(),
        )),
        FileManageResult::Plan { entries, more } => {
            let mut lines: Vec<String> = entries
                .iter()
                .map(|entry| cat.get1(plan_key, "path", &visible_bytes(entry)))
                .collect();
            if *more > 0 {
                lines.push(cat.get1("msg-file-plan-more", "count", &more.to_string()));
            }
            print_lines(lines);
        }
    }
    Ok(())
}

/// The JSON document of one manage result.
fn manage_json(result: &FileManageResult) -> serde_json::Value {
    let mut object = serde_json::Map::new();
    match result {
        FileManageResult::Done { path, from, to } => {
            object.insert("type".into(), "done".into());
            for (key, value) in [("path", path), ("from", from), ("to", to)] {
                if let Some(value) = value {
                    put_bytes(&mut object, key, value);
                }
            }
        }
        FileManageResult::Removed {
            path,
            count,
            stopped,
        } => {
            object.insert("type".into(), "removed".into());
            put_bytes(&mut object, "path", path);
            object.insert("count".into(), (*count).into());
            if *stopped {
                object.insert("stopped".into(), true.into());
            }
        }
        FileManageResult::Plan { entries, more } => {
            object.insert("type".into(), "plan".into());
            let entries: Vec<serde_json::Value> = entries
                .iter()
                .map(|entry| {
                    let mut item = serde_json::Map::new();
                    put_bytes(&mut item, "path", entry);
                    serde_json::Value::Object(item)
                })
                .collect();
            object.insert("entries".into(), entries.into());
            object.insert("more".into(), (*more).into());
        }
    }
    serde_json::Value::Object(object)
}

/// The mode bits that a received file keeps: the permissions alone.
///
/// The set-user-ID, set-group-ID, and sticky bits never pass.
const RECEIVED_MODE_BITS: u32 = 0o777;

/// The time between two draws of the progress line.
const PROGRESS_STEP: Duration = Duration::from_millis(200);

/// The lower-case hex text of a hash.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A files error of this end, with its catalog key and the path.
fn local_error(code: &str, path: &Path) -> ClientError {
    let key = lptr_ipc::file_error_key(code).unwrap_or("error-file-io");
    let mut args = std::collections::BTreeMap::new();
    args.insert(FILE_ARG_PATH.to_string(), path.display().to_string());
    ClientError::IpcError(IpcError::with_args(code, key, args))
}

/// Map an error of the local file system to a files error.
fn local_io_error(error: &std::io::Error, path: &Path) -> ClientError {
    let (code, errno) = lptr_cap_files::fs::error_code(error);
    let key = lptr_ipc::file_error_key(code).unwrap_or("error-file-io");
    let mut args = std::collections::BTreeMap::new();
    args.insert(FILE_ARG_PATH.to_string(), path.display().to_string());
    if let Some(errno) = errno {
        args.insert(lptr_ipc::FILE_ARG_ERRNO.to_string(), errno.to_string());
    }
    ClientError::IpcError(IpcError::with_args(code, key, args))
}

/// Encode the parameters of one read.
fn read_params(
    point: String,
    network: Option<String>,
    path: String,
) -> Result<Vec<u8>, ClientError> {
    lptr_ipc::encode_body(&FileReadParams {
        point,
        path,
        network,
        recursive: false,
    })
    .map_err(|error| ClientError::Protocol(error.to_string()))
}

/// Decode one update of a read.
fn read_update(body: &[u8]) -> Result<FileReadUpdate, ClientError> {
    lptr_ipc::decode_body(body).map_err(|error| ClientError::Protocol(error.to_string()))
}

/// The error of a tree update in the read of one file.
fn tree_update() -> ClientError {
    ClientError::Protocol("a tree update in the read of one file".to_string())
}

/// Check the final of a read against the bytes that arrived.
///
/// The final must carry the size and the SHA-256 of the Target. Both
/// must equal the count and the hash of the received bytes.
fn check_read_end(
    end: StreamEnd,
    received: u64,
    sha256: &[u8],
    name: &Path,
) -> Result<(), ClientError> {
    let StreamEnd::Final(Some(body)) = end else {
        return Err(ClientError::Protocol("the read has no final".to_string()));
    };
    let result: FileReadResult =
        lptr_ipc::decode_body(&body).map_err(|error| ClientError::Protocol(error.to_string()))?;
    // The end of the stream counts, not the size of the head.
    if result.size != received || result.sha256.as_slice() != sha256 {
        return Err(local_error(ERR_HASH_MISMATCH, name));
    }
    Ok(())
}

/// Run `file cat`: write the bytes of one remote file to stdout.
///
/// The bytes are hashed as they go out. The final of the Target must
/// carry the same size and SHA-256, else the command fails with the
/// hash error. A reader of stdout that closes the pipe ends the command
/// quietly. Every other failed write of stdout is an error.
pub async fn run_cat(
    data_dir: &Path,
    point: String,
    network: Option<String>,
    path: String,
) -> Result<(), ClientError> {
    let params = read_params(point, network, path.clone())?;
    let mut stdout = std::io::stdout().lock();
    let mut closed = false;
    let mut hasher = Sha256::new();
    let mut received = 0u64;
    let end = client::call_stream(
        data_dir,
        CMD_FILE_CAT,
        &params,
        |body| match read_update(body)? {
            FileReadUpdate::Begin { .. } => Ok(()),
            FileReadUpdate::Entry { .. }
            | FileReadUpdate::EntryEnd { .. }
            | FileReadUpdate::Skipped { .. } => Err(tree_update()),
            FileReadUpdate::Chunk { data } => {
                hasher.update(&data);
                received = received.saturating_add(data.len() as u64);
                stdout.write_all(&data).map_err(|error| {
                    closed = error.kind() == std::io::ErrorKind::BrokenPipe;
                    ClientError::Io(error)
                })
            }
        },
        None,
    )
    .await;
    // A reader that closed the pipe gets nothing more, and the command
    // ends quietly. The client drops the connection, and the Service
    // closes the stream.
    let end = match end {
        Err(ClientError::Io(_)) if closed => return Ok(()),
        other => other?,
    };
    match stdout.flush() {
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => return Ok(()),
        other => other.map_err(ClientError::Io)?,
    }
    check_read_end(end, received, &hasher.finalize(), Path::new(&path))
}

/// The options of one `file get` command.
#[derive(Debug, Clone)]
pub struct GetArgs {
    /// The Point: a prefix or a full Device ID.
    pub point: String,
    /// The network of the Session, when the person named one.
    pub network: Option<String>,
    /// The path on the Point.
    pub remote: String,
    /// The local path, `-` for stdout, or nothing for the current folder.
    pub local: Option<String>,
    /// Whether an existing local file is replaced.
    pub overwrite: bool,
    /// Whether the remote path is a folder tree to copy.
    pub recursive: bool,
    /// Whether the end prints as JSON.
    pub json: bool,
}

/// How a transfer ended without an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GetEnd {
    /// The file arrived.
    Done,
    /// The tree arrived, but a conflict or a rejected name skipped some
    /// entries. The skipped list is printed, and the code is 1.
    Partial,
    /// The person pressed Ctrl-C. No file was left behind.
    Interrupted,
}

/// The local destination of a `file get`.
///
/// Without a local argument the base name of the remote path lands in
/// the current folder. An existing local folder takes the base name
/// inside it. Every other local path is the file itself.
fn destination(remote: &str, local: Option<&str>) -> Result<PathBuf, ClientError> {
    let base = Path::new(remote)
        .file_name()
        .filter(|name| *name != "~")
        .ok_or_else(|| local_error(ERR_NOT_A_FILE, Path::new(remote)))?;
    Ok(match local {
        None => PathBuf::from(base),
        Some(local) if Path::new(local).is_dir() => Path::new(local).join(base),
        Some(local) => PathBuf::from(local),
    })
}

/// A file under its temporary name, deleted on drop unless committed.
struct TempFile {
    /// The temporary path.
    path: PathBuf,
    /// The open file.
    file: std::fs::File,
    /// Whether the file reached its final name.
    committed: bool,
}

impl TempFile {
    /// Create a new temporary file in the folder of `final_path`.
    ///
    /// The name is the temporary name of
    /// [`lptr_cap_files::fs::temporary_name`]. The file is private to
    /// this user until the commit gives it the mode of the source.
    fn create(final_path: &Path) -> Result<Self, ClientError> {
        let (path, file) = lptr_cap_files::fs::create_temporary(final_path)
            .map_err(|error| local_io_error(&error, final_path))?;
        Ok(Self {
            path,
            file,
            committed: false,
        })
    }

    /// Give the file its mode and time, then its final name.
    ///
    /// Without `overwrite` the name is never replaced, so a name that
    /// appeared during the transfer stays. With it the rename replaces
    /// the name at once.
    fn commit(
        mut self,
        final_path: &Path,
        overwrite: bool,
        mode: u32,
        mtime: Option<SystemTime>,
    ) -> Result<(), ClientError> {
        use std::os::unix::fs::PermissionsExt;
        let failed = |error: std::io::Error| local_io_error(&error, final_path);
        self.file.sync_all().map_err(failed)?;
        if let Some(mtime) = mtime {
            self.file.set_modified(mtime).map_err(failed)?;
        }
        self.file
            .set_permissions(std::fs::Permissions::from_mode(mode & RECEIVED_MODE_BITS))
            .map_err(failed)?;
        if overwrite {
            std::fs::rename(&self.path, final_path).map_err(failed)?;
        } else {
            lptr_cap_files::fs::commit_no_replace(&self.path, final_path).map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    local_error(ERR_EXISTS, final_path)
                } else {
                    failed(error)
                }
            })?;
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// The progress of one transfer.
///
/// The line shows the bytes, the total, the rate, and the time. It is
/// rewritten in place, and only when stderr is a terminal. The line
/// always ends. [`Progress::finish`] draws the last state, also of an
/// empty file. A drop ends a line that an error cut short.
///
/// With `--json` each draw prints one progress event as a JSON line on
/// stdout, and stderr shows no line.
struct Progress<'a, W: Write> {
    /// The catalog of the line.
    cat: &'a Catalog,
    /// Where the line goes, when it shows.
    out: Option<W>,
    /// Whether each draw prints a JSON progress event on stdout.
    json: bool,
    /// The start of the transfer.
    start: Instant,
    /// The last draw.
    drawn: Option<Instant>,
    /// The total of the head.
    total: u64,
    /// The bytes so far.
    done: u64,
    /// The path of the file in a tree transfer, relative to the root
    /// of the tree. A single-file transfer has none.
    rel: Option<Vec<u8>>,
}

impl<'a> Progress<'a, std::io::Stderr> {
    /// The progress of a command: JSON events with `--json`, else a
    /// line on stderr that shows only on a terminal.
    fn new(cat: &'a Catalog, json: bool) -> Self {
        let stderr = std::io::stderr();
        let out = (!json && stderr.is_terminal()).then_some(stderr);
        let mut progress = Self::to(cat, out);
        progress.json = json;
        progress
    }
}

impl<'a, W: Write> Progress<'a, W> {
    /// A progress line to one writer, or a hidden one.
    fn to(cat: &'a Catalog, out: Option<W>) -> Self {
        Self {
            cat,
            out,
            json: false,
            start: Instant::now(),
            drawn: None,
            total: 0,
            done: 0,
            rel: None,
        }
    }

    /// Count bytes and draw the line at most once per step.
    fn add(&mut self, bytes: usize) {
        self.done = self.done.saturating_add(bytes as u64);
        let now = Instant::now();
        if self.drawn.is_none_or(|drawn| now - drawn >= PROGRESS_STEP) {
            self.draw(now);
        }
    }

    /// The seconds since the start, and the rate in bytes per second.
    fn rate(&self, now: Instant) -> (f64, u64) {
        let secs = (now - self.start).as_secs_f64();
        let rate = if secs > 0.0 {
            (self.done as f64 / secs) as u64
        } else {
            0
        };
        (secs, rate)
    }

    /// The JSON progress event: the bytes, the total, the rate, and the
    /// seconds since the start. In a tree transfer the event names its
    /// file in `rel`, in the form of the entry line.
    fn event(&self, now: Instant) -> serde_json::Value {
        let (secs, rate) = self.rate(now);
        let mut object = serde_json::Map::new();
        object.insert("type".into(), "progress".into());
        if let Some(rel) = self.rel.as_deref() {
            put_bytes(&mut object, "rel", rel);
        }
        object.insert("bytes".into(), self.done.into());
        object.insert("total".into(), self.total.into());
        object.insert("rate".into(), rate.into());
        object.insert("secs".into(), secs.into());
        serde_json::Value::Object(object)
    }

    /// The text of the line.
    fn line(&self, now: Instant) -> String {
        let (secs, rate) = self.rate(now);
        self.cat.get3(
            "msg-file-progress",
            "bytes",
            &format!("{}/{}", self.done, self.total),
            "rate",
            &rate.to_string(),
            "secs",
            &format!("{secs:.1}"),
        )
    }

    /// Draw the line in place. The erase clears the tail of a longer
    /// line.
    fn draw(&mut self, now: Instant) {
        self.drawn = Some(now);
        if self.json {
            print_line(self.event(now));
        }
        let line = self.line(now);
        if let Some(out) = self.out.as_mut() {
            let _ = write!(out, "\r{line}\x1b[K");
            let _ = out.flush();
        }
    }

    /// Draw the last state and end the line.
    fn finish(&mut self) {
        self.draw(Instant::now());
        if let Some(mut out) = self.out.take() {
            let _ = writeln!(out);
        }
    }

    /// Take the line off the terminal for a moment.
    ///
    /// Another text then starts on a row of its own. The next draw
    /// shows the line again. A hidden line and the JSON events do not
    /// change.
    fn clear(&mut self) {
        if let Some(out) = self.out.as_mut()
            && self.drawn.take().is_some()
        {
            let _ = write!(out, "\r\x1b[K");
            let _ = out.flush();
        }
    }
}

/// One step of a tree put that the sender passes to the progress.
///
/// A file step and an end step go before their input, and a bytes step
/// after its input. Each step thus comes before the answer of the
/// Target to its entry.
#[derive(Debug)]
enum PutStep {
    /// A file entry: its path and its size at the walk.
    File {
        /// The path of the file, relative to the root of the tree.
        rel: Vec<u8>,
        /// The size of the file at the walk.
        size: u64,
    },
    /// Bytes of the current file went out.
    Bytes(usize),
    /// The bytes of the current file end.
    End,
}

impl PutStep {
    /// The step of one input before it goes out, if it has one.
    fn before(input: &FilePutInput) -> Option<Self> {
        match input {
            FilePutInput::Entry {
                rel, kind, size, ..
            } if entry_kind(kind) == EntryKind::File => Some(Self::File {
                rel: rel.clone(),
                size: *size,
            }),
            FilePutInput::EntryEnd { .. } => Some(Self::End),
            _ => None,
        }
    }
}

/// The progress of the files of a tree put.
///
/// Each file gets a progress of its own, so the count and the clock
/// start again for each file.
struct TreeProgress<'a> {
    /// The catalog of the lines.
    cat: &'a Catalog,
    /// Whether each draw prints a JSON progress event.
    json: bool,
    /// The progress of the current file. It names the file.
    current: Option<Progress<'a, std::io::Stderr>>,
}

impl<'a> TreeProgress<'a> {
    /// The progress of a new tree put.
    fn new(cat: &'a Catalog, json: bool) -> Self {
        Self {
            cat,
            json,
            current: None,
        }
    }

    /// Apply one step of the sender.
    fn step(&mut self, step: PutStep) {
        match step {
            PutStep::File { rel, size } => {
                let mut line = Progress::new(self.cat, self.json);
                line.total = size;
                line.rel = Some(rel);
                self.current = Some(line);
            }
            PutStep::Bytes(len) => {
                if let Some(line) = self.current.as_mut() {
                    line.add(len);
                }
            }
            PutStep::End => {
                if let Some(mut line) = self.current.take() {
                    line.finish();
                }
            }
        }
    }

    /// Make a row for the line of one refused or skipped entry.
    ///
    /// The line of the current file leaves the terminal, and its next
    /// draw shows it again. A refused current file ends its progress
    /// without a last draw: the Target drops its bytes.
    fn make_room(&mut self, rel: &[u8]) {
        let refused = self
            .current
            .as_ref()
            .is_some_and(|line| line.rel.as_deref() == Some(rel));
        if let Some(line) = self.current.as_mut() {
            line.clear();
        }
        if refused {
            self.current = None;
        }
    }
}

impl<W: Write> Drop for Progress<'_, W> {
    fn drop(&mut self) {
        // A transfer that ended early ends its line, so an error text
        // starts on a line of its own.
        if self.drawn.is_some()
            && let Some(mut out) = self.out.take()
        {
            let _ = writeln!(out);
        }
    }
}

/// The time of a time text, before 1970 too.
fn time_of(text: &str) -> Option<SystemTime> {
    parse_time(text).and_then(|(secs, nanos)| lptr_cap_files::fs::system_time(secs, nanos))
}

/// Print the JSON end line of one transfer.
fn print_end_json(path: &[u8], size: u64, sha256: &[u8]) {
    let mut object = serde_json::Map::new();
    object.insert("type".into(), "end".into());
    put_bytes(&mut object, "path", path);
    object.insert("size".into(), size.into());
    object.insert("sha256".into(), hex(sha256).into());
    print_line(serde_json::Value::Object(object));
}

/// Take Ctrl-C from now on, and send the stop at the first one.
///
/// The handler exists when this call returns. A caller therefore calls
/// it before its first side effect, such as a temporary file or a
/// request. A later Ctrl-C then never ends the process without the
/// cleanup. The second Ctrl-C runs `second`.
///
/// Without a handler, Ctrl-C keeps the default action of the system.
fn on_interrupt(
    second: impl FnOnce() + Send + 'static,
) -> (
    tokio::task::JoinHandle<()>,
    tokio::sync::oneshot::Receiver<()>,
) {
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    // `tokio::signal::ctrl_c` makes its handler at the first poll only.
    let signals = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt());
    let interrupt = tokio::spawn(async move {
        let Ok(mut signals) = signals else {
            // The end of this task drops `stop_tx`, and a stream reads
            // that as a stop.
            return std::future::pending().await;
        };
        if signals.recv().await.is_some() {
            let _ = stop_tx.send(());
            if signals.recv().await.is_some() {
                second();
            }
        }
    });
    (interrupt, stop_rx)
}

/// Run `file get`: read one remote file into a local file or stdout.
///
/// The bytes go to a hidden temporary file in the destination folder.
/// The hash of the bytes must match the hash of the Target, and the
/// file then takes its final name. A failure, a mismatch, and Ctrl-C
/// delete the temporary file.
pub async fn run_get(cat: &Catalog, data_dir: &Path, args: GetArgs) -> Result<GetEnd, ClientError> {
    let params = read_params(
        args.point.clone(),
        args.network.clone(),
        args.remote.clone(),
    )?;
    if args.recursive {
        return run_get_tree(cat, data_dir, args).await;
    }
    if args.local.as_deref() == Some("-") {
        run_cat(data_dir, args.point, args.network, args.remote).await?;
        return Ok(GetEnd::Done);
    }
    let final_path = destination(&args.remote, args.local.as_deref())?;
    // The conflict check comes before any byte.
    if !args.overwrite && std::fs::symlink_metadata(&final_path).is_ok() {
        return Err(local_error(ERR_EXISTS, &final_path));
    }
    // Ctrl-C ends the stream. The temporary file then goes with its
    // guard, and the command returns 130.
    let (interrupt, stop_rx) = on_interrupt(|| {});
    let mut temp = TempFile::create(&final_path)?;
    let mut hasher = Sha256::new();
    let mut progress = Progress::new(cat, args.json);
    let mut received = 0u64;
    let mut head = None;
    let end = client::call_stream(
        data_dir,
        CMD_FILE_GET,
        &params,
        |body| match read_update(body)? {
            FileReadUpdate::Begin { size, mtime, mode } => {
                progress.total = size;
                head = Some((mtime, mode));
                Ok(())
            }
            FileReadUpdate::Entry { .. }
            | FileReadUpdate::EntryEnd { .. }
            | FileReadUpdate::Skipped { .. } => Err(tree_update()),
            FileReadUpdate::Chunk { data } => {
                temp.file
                    .write_all(&data)
                    .map_err(|error| local_io_error(&error, &temp.path))?;
                hasher.update(&data);
                received = received.saturating_add(data.len() as u64);
                progress.add(data.len());
                Ok(())
            }
        },
        Some(stop_rx),
    )
    .await;
    interrupt.abort();
    let end = match end {
        Ok(StreamEnd::Stopped) => return Ok(GetEnd::Interrupted),
        other => other?,
    };
    progress.finish();
    let sha256 = hasher.finalize();
    check_read_end(end, received, &sha256, &final_path)?;
    let (mtime, mode) = head.unwrap_or_default();
    temp.commit(&final_path, args.overwrite, mode, time_of(&mtime))?;
    if args.json {
        let path = std::path::absolute(&final_path).unwrap_or(final_path);
        print_end_json(path.as_os_str().as_encoded_bytes(), received, &sha256);
    }
    Ok(GetEnd::Done)
}

/// The options of one `file put` command.
#[derive(Debug, Clone)]
pub struct PutArgs {
    /// The Point: a prefix or a full Device ID.
    pub point: String,
    /// The network of the Session, when the person named one.
    pub network: Option<String>,
    /// The local file, or `-` for stdin.
    pub local: String,
    /// The path on the Point.
    pub remote: String,
    /// Whether an existing file on the Point is replaced.
    pub overwrite: bool,
    /// Whether the local path is a folder tree to copy.
    pub recursive: bool,
    /// Whether the end prints as JSON.
    pub json: bool,
}

/// The mode of a file that comes from stdin.
const STDIN_MODE: u32 = 0o644;

/// The source of a `file put`: an open local file or stdin.
struct PutSource {
    /// The reader of the bytes.
    reader: Box<dyn std::io::Read + Send>,
    /// The base name of the source. Stdin has none.
    name: String,
    /// The size, when the source is a file.
    size: Option<u64>,
    /// The Unix mode bits.
    mode: u32,
    /// The modification time text.
    mtime: String,
}

/// Open the source of a `file put` before any stream opens.
///
/// A path that the CLI cannot read fails here. A folder gives
/// `not_a_file`, and a FIFO, a device, or a socket gives
/// `special_file`.
fn open_source(local: &str) -> Result<PutSource, ClientError> {
    use std::os::unix::fs::MetadataExt;
    if local == "-" {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        let secs = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        return Ok(PutSource {
            reader: Box::new(std::io::stdin()),
            name: String::new(),
            size: None,
            mode: STDIN_MODE,
            mtime: lptr_cap_files::fs::format_time(secs, now.subsec_nanos()),
        });
    }
    let path = Path::new(local);
    let meta = std::fs::metadata(path).map_err(|error| local_io_error(&error, path))?;
    if meta.is_dir() {
        return Err(local_error(ERR_NOT_A_FILE, path));
    }
    if !meta.is_file() {
        return Err(local_error(ERR_SPECIAL_FILE, path));
    }
    let file = std::fs::File::open(path).map_err(|error| local_io_error(&error, path))?;
    let (secs, nanos) = lptr_cap_files::fs::file_time(&meta);
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(PutSource {
        reader: Box::new(file),
        name,
        size: Some(meta.len()),
        mode: meta.mode() & 0o7777,
        mtime: lptr_cap_files::fs::format_time(secs, nanos),
    })
}

/// Fill a buffer from a reader up to its length or to the end.
fn fill(reader: &mut dyn std::io::Read, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

/// Read the source in input chunks on a blocking thread.
///
/// The queue holds one chunk, so the read waits for the socket. An
/// empty chunk marks the end of the source.
fn read_source(
    mut reader: Box<dyn std::io::Read + Send>,
) -> tokio::sync::mpsc::Receiver<std::io::Result<Vec<u8>>> {
    let (chunks_tx, chunks_rx) = tokio::sync::mpsc::channel(1);
    tokio::task::spawn_blocking(move || {
        loop {
            let mut chunk = vec![0; MAX_PUT_INPUT_DATA];
            let read = fill(reader.as_mut(), &mut chunk);
            let end = !matches!(read, Ok(read) if read > 0);
            let item = read.map(|read| {
                chunk.truncate(read);
                chunk
            });
            if chunks_tx.blocking_send(item).is_err() || end {
                return;
            }
        }
    });
    chunks_rx
}

/// The final error of a put that ended before its end, or a protocol
/// error.
fn put_stopped(message: Option<Result<lptr_ipc::ServerMsg, ClientError>>) -> ClientError {
    match message {
        Some(Ok(lptr_ipc::ServerMsg::Final {
            error: Some(error), ..
        })) => ClientError::IpcError(error),
        Some(Ok(_)) => ClientError::Protocol("a put message out of order".to_string()),
        Some(Err(error)) => error,
        None => ClientError::ServiceStopped,
    }
}

/// Run `file put`: write one local file, or stdin, to a file of a Point.
///
/// The CLI opens the source before any stream. The Service answers
/// ready when the Target holds its temporary file. The bytes then go as
/// input chunks of at most 1 MiB, with the SHA-256 at the end. The
/// final names the path, the size, and the hash of the Target, and both
/// must match. Ctrl-C drops the connection: the Target then deletes its
/// temporary file, and the command returns 130.
pub async fn run_put(cat: &Catalog, data_dir: &Path, args: PutArgs) -> Result<GetEnd, ClientError> {
    if args.recursive {
        return run_put_tree(cat, data_dir, args).await;
    }
    let source = open_source(&args.local)?;
    let params = lptr_ipc::encode_body(&FilePutParams {
        point: args.point,
        path: args.remote,
        name: source.name,
        overwrite: args.overwrite,
        size: source.size,
        mode: source.mode,
        mtime: source.mtime,
        network: args.network,
        recursive: false,
    })
    .map_err(|error| ClientError::Protocol(error.to_string()))?;
    let (reader, mut writer) = client::open_connection(data_dir).await?;
    let (interrupt, mut stop) = on_interrupt(|| {});
    client::send_request(&mut writer, CMD_FILE_PUT, &params).await?;
    let mut messages = client::spawn_server_reader(reader);
    let ended = send_put_bytes(
        &mut messages,
        &mut writer,
        &mut stop,
        source.reader,
        Progress::new(cat, args.json),
        source.size,
    )
    .await;
    let Some((size, sha256)) = ended? else {
        interrupt.abort();
        return Ok(GetEnd::Interrupted);
    };
    let final_message = tokio::select! {
        Ok(()) = &mut stop => {
            interrupt.abort();
            return Ok(GetEnd::Interrupted);
        }
        message = messages.recv() => message,
    };
    interrupt.abort();
    let body = match final_message {
        Some(Ok(lptr_ipc::ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        })) => body,
        other => return Err(put_stopped(other)),
    };
    let result: FilePutResult =
        lptr_ipc::decode_body(&body).map_err(|error| ClientError::Protocol(error.to_string()))?;
    let path = PathBuf::from(std::ffi::OsStr::from_bytes(&result.path));
    if result.size != size || result.sha256 != sha256 {
        return Err(local_error(ERR_HASH_MISMATCH, &path));
    }
    if args.json {
        print_end_json(&result.path, size, &sha256);
    }
    Ok(GetEnd::Done)
}

/// Send the bytes of a put after the ready update.
///
/// The answer is the size and the SHA-256 of the sent bytes, or nothing
/// after Ctrl-C. A final of the Service before the end is its error.
async fn send_put_bytes(
    messages: &mut tokio::sync::mpsc::Receiver<Result<lptr_ipc::ServerMsg, ClientError>>,
    writer: &mut tokio::net::unix::OwnedWriteHalf,
    stop: &mut tokio::sync::oneshot::Receiver<()>,
    reader: Box<dyn std::io::Read + Send>,
    mut progress: Progress<'_, std::io::Stderr>,
    size: Option<u64>,
) -> Result<Option<(u64, Vec<u8>)>, ClientError> {
    let secs =
        client::first_reply_deadline(CMD_FILE_PUT).unwrap_or(client::FILES_FIRST_READ_TIMEOUT_SECS);
    let first = tokio::select! {
        Ok(()) = &mut *stop => return Ok(None),
        first = tokio::time::timeout(Duration::from_secs(secs), messages.recv()) => first
            .map_err(|_| ClientError::NoReply(secs))?,
    };
    match first {
        Some(Ok(lptr_ipc::ServerMsg::Update { body })) => {
            let update: FilePutUpdate = lptr_ipc::decode_body(&body)
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
            if update != (FilePutUpdate::Ready {}) {
                return Err(ClientError::Protocol(
                    "a put update out of order".to_string(),
                ));
            }
        }
        other => return Err(put_stopped(other)),
    }
    progress.total = size.unwrap_or(0);
    let mut chunks = read_source(reader);
    let mut hasher = Sha256::new();
    let mut sent = 0u64;
    loop {
        let chunk = tokio::select! {
            Ok(()) = &mut *stop => return Ok(None),
            message = messages.recv() => return Err(put_stopped(message)),
            chunk = chunks.recv() => chunk,
        };
        let data = match chunk {
            Some(Ok(data)) if !data.is_empty() => data,
            Some(Ok(_)) | None => break,
            Some(Err(error)) => {
                let path = Path::new("-");
                return Err(local_io_error(&error, path));
            }
        };
        hasher.update(&data);
        sent = sent.saturating_add(data.len() as u64);
        let len = data.len();
        let body = lptr_ipc::encode_body(&FilePutInput::Chunk { data })
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        tokio::select! {
            Ok(()) = &mut *stop => return Ok(None),
            message = messages.recv() => return Err(put_stopped(message)),
            written = client::send_input(writer, body) => {
                if let Err(error) = written {
                    return Err(after_failed_input(messages, error).await);
                }
            }
        }
        progress.add(len);
    }
    progress.finish();
    let sha256 = hasher.finalize().to_vec();
    let body = lptr_ipc::encode_body(&FilePutInput::End {
        sha256: sha256.clone(),
    })
    .map_err(|error| ClientError::Protocol(error.to_string()))?;
    if let Err(error) = client::send_input(writer, body).await {
        return Err(after_failed_input(messages, error).await);
    }
    Ok(Some((sent, sha256)))
}

/// How long a put waits for the reason of the Service after a failed
/// input write.
const FAILED_INPUT_BOUND: Duration = Duration::from_secs(10);

/// The error of a put after an input write failed.
///
/// A Service that ended the put sent its final error first, and it then
/// closed the connection. A failure of this end gets no final. The wait
/// therefore has a bound, and the write error is then the answer.
async fn after_failed_input(
    messages: &mut tokio::sync::mpsc::Receiver<Result<lptr_ipc::ServerMsg, ClientError>>,
    error: ClientError,
) -> ClientError {
    match tokio::time::timeout(FAILED_INPUT_BOUND, messages.recv()).await {
        Ok(message) => put_stopped(message),
        Err(_) => error,
    }
}

/// The group of an entry: the folders come before every other kind.
fn group(entry: &FileEntry) -> u8 {
    u8::from(entry.kind != "folder")
}

/// The place of a kind in the `kind` order.
fn kind_rank(kind: &str) -> u8 {
    match kind {
        "folder" => 0,
        "file" => 1,
        "link" => 2,
        _ => 3,
    }
}

/// The modification time of an entry as seconds and nanoseconds.
///
/// A time that does not parse sorts first.
fn modified(entry: &FileEntry) -> (i64, u32) {
    parse_time(&entry.mtime).unwrap_or((i64::MIN, 0))
}

/// Compare two names without regard to case, then by their bytes.
fn compare_names(a: &[u8], b: &[u8]) -> Ordering {
    let fold = |name: &[u8]| String::from_utf8_lossy(name).to_lowercase();
    fold(a).cmp(&fold(b)).then_with(|| a.cmp(b))
}

/// Sort the entries of a listing.
///
/// The folders come first in every order. Inside each group the key
/// orders the entries, and `reverse` flips that order. Two entries with
/// the same key order by name, in the same direction.
pub fn sort_entries(entries: &mut [FileEntry], key: SortKey, reverse: bool) {
    entries.sort_by(|a, b| {
        let by_key = match key {
            SortKey::Name => Ordering::Equal,
            SortKey::Modified => modified(a).cmp(&modified(b)),
            SortKey::Size => a.size.cmp(&b.size),
            SortKey::Kind => kind_rank(&a.kind).cmp(&kind_rank(&b.kind)),
        };
        let inside = by_key.then_with(|| compare_names(&a.name, &b.name));
        let inside = if reverse { inside.reverse() } else { inside };
        group(a).cmp(&group(b)).then(inside)
    });
}

/// The visible form of a name.
///
/// A byte that is no UTF-8 takes an escape. The rest takes the escapes
/// of [`visible_one_line`].
pub fn visible_bytes(bytes: &[u8]) -> String {
    let mut text = String::new();
    for chunk in bytes.utf8_chunks() {
        text.push_str(&visible_one_line(chunk.valid()));
        for byte in chunk.invalid() {
            text.push_str(&format!("\\x{byte:02x}"));
        }
    }
    text
}

/// The word of a kind in the catalog.
fn kind_word(cat: &Catalog, kind: &str) -> String {
    match kind {
        "folder" => cat.get("kind-folder"),
        "file" => cat.get("kind-file"),
        "link" => cat.get("kind-link"),
        "other" => cat.get("kind-other"),
        unknown => visible_one_line(unknown),
    }
}

/// The name cell of an entry. A link adds an arrow and its target.
fn name_cell(entry: &FileEntry) -> String {
    match &entry.target {
        Some(target) => format!(
            "{} -> {}",
            visible_bytes(&entry.name),
            visible_bytes(target)
        ),
        None => visible_bytes(&entry.name),
    }
}

/// The modification time of an entry in the local time of this Point.
fn local_time_cell(mtime: &str) -> String {
    match parse_time(mtime) {
        Some((secs, _)) => local_time_text(secs),
        None => visible_one_line(mtime),
    }
}

/// Format seconds since 1970 as `YYYY-MM-DD HH:MM` in the local time.
///
/// The zone is the zone of this process: `TZ`, else the zone of the
/// system. A time that the system cannot convert prints in UTC.
pub fn local_time_text(secs: i64) -> String {
    let Some(time) = libc::time_t::try_from(secs).ok() else {
        return lptr_cap_files::fs::format_time(secs, 0);
    };
    // SAFETY: `tm` is plain data, and all zeros is a valid value of it.
    let mut fields: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers point to live values of this frame for the
    // whole call. `localtime_r` writes only to `fields`, and it keeps
    // no pointer after it returns. It is the thread-safe form.
    let converted = unsafe { libc::localtime_r(&time, &mut fields) };
    if converted.is_null() {
        return lptr_cap_files::fs::format_time(secs, 0);
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        i64::from(fields.tm_year) + 1900,
        fields.tm_mon + 1,
        fields.tm_mday,
        fields.tm_hour,
        fields.tm_min
    )
}

/// The number of columns of the listing table.
const LS_COLUMNS: usize = 4;

/// Build the lines of the table of a listing.
///
/// The columns are NAME, KIND, SIZE, and MODIFIED. Without `all` an
/// entry whose name starts with `.` stays out. An empty listing gives
/// no line.
fn ls_table(cat: &Catalog, entries: &[FileEntry], all: bool) -> Vec<String> {
    let rows: Vec<[String; LS_COLUMNS]> = entries
        .iter()
        .filter(|entry| all || !entry.hidden)
        .map(|entry| {
            [
                name_cell(entry),
                kind_word(cat, &entry.kind),
                entry.size.to_string(),
                local_time_cell(&entry.mtime),
            ]
        })
        .collect();
    if rows.is_empty() {
        return Vec::new();
    }
    let header: [String; LS_COLUMNS] = [
        cat.get("header-peer-name"),
        cat.get("header-kind"),
        cat.get("header-size"),
        cat.get("header-modified"),
    ];
    let mut widths = header.each_ref().map(|cell| width_of(cell));
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(width_of(cell));
        }
    }
    let mut table = Vec::with_capacity(rows.len() + 1);
    for row in std::iter::once(&header).chain(rows.iter()) {
        let mut line = String::new();
        for (index, (cell, width)) in row.iter().zip(widths).enumerate() {
            if index + 1 == LS_COLUMNS {
                line.push_str(cell);
            } else {
                line.push_str(&pad_to(cell, width + COLUMN_GAP));
            }
        }
        table.push(line.trim_end().to_string());
    }
    table
}

/// Add a byte string to a JSON object under a key.
///
/// A UTF-8 value is a JSON string. Every other value is the visible
/// form under the key and the bytes under `<key>_bytes`.
fn put_bytes(object: &mut serde_json::Map<String, serde_json::Value>, key: &str, bytes: &[u8]) {
    match std::str::from_utf8(bytes) {
        Ok(text) => {
            object.insert(key.to_string(), serde_json::Value::from(text));
        }
        Err(_) => {
            object.insert(
                key.to_string(),
                serde_json::Value::from(visible_bytes(bytes)),
            );
            object.insert(
                format!("{key}_bytes"),
                serde_json::Value::from(bytes.to_vec()),
            );
        }
    }
}

/// The JSON value of one entry.
fn entry_json(entry: &FileEntry) -> serde_json::Value {
    let mut object = serde_json::Map::new();
    put_bytes(&mut object, "name", &entry.name);
    object.insert("kind".into(), entry.kind.clone().into());
    object.insert("size".into(), entry.size.into());
    object.insert("mtime".into(), entry.mtime.clone().into());
    object.insert("mode".into(), entry.mode.into());
    object.insert("hidden".into(), entry.hidden.into());
    if let Some(target) = &entry.target {
        put_bytes(&mut object, "target", target);
    }
    serde_json::Value::Object(object)
}

/// The JSON document of a listing.
///
/// The document holds every entry with its `hidden` flag, in the order
/// of the table. The time is RFC 3339 in UTC.
fn ls_json(result: &FileLsResult, entries: &[FileEntry]) -> String {
    let mut object = serde_json::Map::new();
    put_bytes(&mut object, "path", &result.path);
    object.insert(
        "entries".into(),
        serde_json::Value::Array(entries.iter().map(entry_json).collect()),
    );
    serde_json::to_string_pretty(&serde_json::Value::Object(object)).unwrap_or_default()
}

/// The lines of a stat answer.
fn stat_lines(cat: &Catalog, result: &FileStatResult) -> Vec<String> {
    let field = |key: &str, value: String| format!("{}:  {value}", cat.get(key));
    let mut lines = vec![
        field("label-path", visible_bytes(&result.path)),
        field("label-kind", kind_word(cat, &result.kind)),
        field("label-size", result.size.to_string()),
        field("label-mode", format!("{:04o}", result.mode)),
        field("label-modified", local_time_cell(&result.mtime)),
    ];
    if let Some(target) = &result.target {
        lines.push(field("label-target", visible_bytes(target)));
    }
    if let Some(children) = result.children {
        lines.push(field("label-children", children.to_string()));
    }
    lines
}

/// The JSON document of a stat answer.
fn stat_json(result: &FileStatResult) -> String {
    let mut object = serde_json::Map::new();
    put_bytes(&mut object, "path", &result.path);
    object.insert("kind".into(), result.kind.clone().into());
    object.insert("size".into(), result.size.into());
    object.insert("mtime".into(), result.mtime.clone().into());
    object.insert("mode".into(), result.mode.into());
    object.insert("hidden".into(), result.hidden.into());
    if let Some(target) = &result.target {
        put_bytes(&mut object, "target", target);
    }
    if let Some(children) = result.children {
        object.insert("children".into(), children.into());
    }
    serde_json::to_string_pretty(&serde_json::Value::Object(object)).unwrap_or_default()
}

/// The text of a reason that a peer sent.
///
/// An honest peer sends a word of the protocol: lowercase ASCII
/// letters, digits, and the underscore, up to 64 characters. Every
/// other text prints as one fixed word, so no control byte of a peer
/// reaches the terminal.
fn reason_text(reason: &str) -> &str {
    let readable = !reason.is_empty()
        && reason.len() <= 64
        && reason
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    if readable { reason } else { "unreadable_code" }
}

/// The output of one tree transfer.
///
/// Each listed entry prints when it arrives. A skipped or rejected
/// entry gives one line on stderr. With `--json` every listed entry is
/// one JSON line on stdout. The output keeps counts only, so its state
/// does not grow with the tree.
struct TreeOutput<'a> {
    /// The catalog of the lines.
    cat: &'a Catalog,
    /// Whether the lines print as JSON.
    json: bool,
    /// Whether a conflict or a rejected name skipped an entry.
    partial: bool,
    /// The number of written files.
    files: u64,
    /// The number of skipped and rejected entries.
    skipped: u64,
}

impl<'a> TreeOutput<'a> {
    /// The output of a new transfer.
    fn new(cat: &'a Catalog, json: bool) -> Self {
        Self {
            cat,
            json,
            partial: false,
            files: 0,
            skipped: 0,
        }
    }

    /// List one entry.
    fn line(&mut self, rel: &[u8], kind: EntryKind, status: &str, reason: Option<&str>) {
        let status = match status {
            STATUS_WRITTEN => STATUS_WRITTEN,
            STATUS_REJECTED => STATUS_REJECTED,
            _ => STATUS_SKIPPED,
        };
        let reason = reason.map(reason_text);
        if status == STATUS_WRITTEN {
            if kind == EntryKind::File {
                self.files += 1;
            }
        } else {
            self.skipped += 1;
            if reason != Some(ERR_SPECIAL_FILE) {
                self.partial = true;
            }
            eprintln!(
                "{}",
                self.cat.get3(
                    "msg-file-tree-skipped",
                    "status",
                    status,
                    "rel",
                    &visible_bytes(rel),
                    "reason",
                    reason.unwrap_or_default(),
                )
            );
        }
        if self.json {
            let mut object = serde_json::Map::new();
            object.insert("type".into(), "entry".into());
            put_bytes(&mut object, "rel", rel);
            object.insert("status".into(), status.into());
            if let Some(reason) = reason {
                object.insert("reason".into(), reason.into());
            }
            print_line(serde_json::Value::Object(object));
        }
    }

    /// Print the end line of `--json`, and give the end of the command.
    fn end(&self, files: u64) -> GetEnd {
        if self.json {
            let mut object = serde_json::Map::new();
            object.insert("type".into(), "end".into());
            object.insert("files".into(), files.into());
            object.insert("skipped".into(), self.skipped.into());
            print_line(serde_json::Value::Object(object));
        }
        if self.partial {
            GetEnd::Partial
        } else {
            GetEnd::Done
        }
    }
}

/// The kind of an entry from its wire word.
fn entry_kind(word: &str) -> EntryKind {
    match word {
        "folder" => EntryKind::Folder,
        "file" => EntryKind::File,
        "link" => EntryKind::Link,
        _ => EntryKind::Other,
    }
}

/// The client error of a files error of this end.
fn file_error(error: &lptr_cap_files::fs::FileError) -> ClientError {
    let key = lptr_ipc::file_error_key(error.code).unwrap_or("error-file-io");
    let mut args = std::collections::BTreeMap::new();
    args.insert(FILE_ARG_PATH.to_string(), error.path.display().to_string());
    if let Some(errno) = error.errno {
        args.insert(lptr_ipc::FILE_ARG_ERRNO.to_string(), errno.to_string());
    }
    ClientError::IpcError(IpcError::with_args(error.code, key, args))
}

/// The local root of a tree get: the copy-by-name rule.
///
/// An existing local folder takes the tree under the base name of the
/// remote folder. Every other local path becomes the copy. A trailing
/// slash on the remote path has no meaning.
fn tree_destination(remote: &str, local: Option<&str>) -> Result<PathBuf, ClientError> {
    destination(remote.trim_end_matches('/'), local)
}

/// Run `file get --recursive`: copy one remote folder tree.
///
/// The tree lands by the copy-by-name rule. The shared tree receiver
/// writes each entry below the root and never follows a link on the
/// way. Each file goes to a temporary file of its own and takes its name
/// after its hash matches. A conflict, a rejected name, and a special
/// file are skipped and listed. A conflict or a rejected name gives
/// exit 1.
async fn run_get_tree(
    cat: &Catalog,
    data_dir: &Path,
    args: GetArgs,
) -> Result<GetEnd, ClientError> {
    let params = lptr_ipc::encode_body(&FileReadParams {
        point: args.point.clone(),
        path: args.remote.clone(),
        network: args.network.clone(),
        recursive: true,
    })
    .map_err(|error| ClientError::Protocol(error.to_string()))?;
    let root = tree_destination(&args.remote, args.local.as_deref())?;
    match std::fs::symlink_metadata(&root) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err(local_error(ERR_EXISTS, &root)),
        Err(_) => {}
    }
    // The root folder comes with the root entry, so a wrong remote path
    // leaves no local folder.
    let mut tree = TreeWriter::new(root, args.overwrite);
    let mut out = TreeOutput::new(cat, args.json);
    // The file entries and the skipped records of the Target, as they
    // arrived. The final counts of the Target must match them.
    let (mut sent_files, mut sent_skipped) = (0u64, 0u64);
    let mut progress: Option<Progress<'_, std::io::Stderr>> = None;
    let (interrupt, stop_rx) = on_interrupt(|| {});
    let end = client::call_stream(
        data_dir,
        CMD_FILE_GET,
        &params,
        |body| match read_update(body)? {
            FileReadUpdate::Entry {
                rel,
                kind,
                size,
                mode,
                mtime,
                target,
            } => {
                let kind = entry_kind(&kind);
                if kind == EntryKind::File {
                    sent_files += 1;
                }
                let result = tree
                    .entry(&rel, kind, mode, &mtime, target.as_deref())
                    .map_err(|error| file_error(&error))?;
                if tree.in_file() {
                    let mut line = Progress::new(cat, args.json);
                    line.total = size;
                    line.rel = Some(rel);
                    progress = Some(line);
                }
                if let Some(result) = result
                    && !(result.kind == EntryKind::Folder && result.status == STATUS_WRITTEN)
                {
                    out.line(&result.rel, result.kind, result.status, result.reason);
                }
                Ok(())
            }
            FileReadUpdate::Chunk { data } => {
                let len = data.len();
                tree.chunk(data).map_err(|error| file_error(&error))?;
                if let Some(line) = progress.as_mut() {
                    line.add(len);
                }
                Ok(())
            }
            FileReadUpdate::EntryEnd { rel, sha256 } => {
                if let Some(mut line) = progress.take() {
                    line.finish();
                }
                if let Some(result) = tree
                    .file_end(&rel, &sha256)
                    .map_err(|error| file_error(&error))?
                {
                    out.line(&result.rel, result.kind, result.status, result.reason);
                }
                Ok(())
            }
            FileReadUpdate::Skipped { rel, reason } => {
                sent_skipped += 1;
                out.line(&rel, EntryKind::Other, STATUS_SKIPPED, Some(&reason));
                Ok(())
            }
            FileReadUpdate::Begin { .. } => Err(ClientError::Protocol(
                "a file head in a tree read".to_string(),
            )),
        },
        Some(stop_rx),
    )
    .await;
    interrupt.abort();
    drop(progress);
    let end = match end {
        Ok(StreamEnd::Stopped) => return Ok(GetEnd::Interrupted),
        other => other?,
    };
    let StreamEnd::Final(Some(body)) = end else {
        return Err(ClientError::Protocol(
            "the tree read has no final".to_string(),
        ));
    };
    let result: FileTreeResult =
        lptr_ipc::decode_body(&body).map_err(|error| ClientError::Protocol(error.to_string()))?;
    tree.finish().map_err(|error| file_error(&error))?;
    if (result.files, result.skipped) != (sent_files, sent_skipped) {
        return Err(tree_counts_differ());
    }
    Ok(out.end(out.files))
}

/// The error of final counts that differ from the entries of the
/// Target. Such a Target lost or added a record on the way.
fn tree_counts_differ() -> ClientError {
    ClientError::Protocol("the tree counts differ from the received entries".to_string())
}

/// Map one message of the local walk to the input of a tree put.
///
/// A chunk and a skipped entry give nothing here: the caller handles
/// them.
fn walk_input(message: FilesMsg) -> Option<FilePutInput> {
    match message {
        FilesMsg::TreeEntry {
            rel,
            kind,
            size,
            mode,
            mtime,
            target,
        } => Some(FilePutInput::Entry {
            rel: rel.0,
            kind: kind.as_word().to_string(),
            size,
            mode,
            mtime,
            target: target.map(|target| target.0),
        }),
        FilesMsg::FileEnd { rel, sha256 } => Some(FilePutInput::EntryEnd { rel: rel.0, sha256 }),
        _ => None,
    }
}

/// The number of progress steps that wait for the answer loop of a tree
/// put. A full queue holds the sender.
const STEP_QUEUE: usize = 16;

/// One local skipped entry of a tree put: the path and the reason.
type LocalSkip = (Vec<u8>, String);

/// Walk the local tree and pass the inputs of a tree put on.
///
/// Consecutive chunks join up to [`MAX_PUT_INPUT_DATA`], so one input
/// fills one credit window. Each local skipped entry goes to `skips`
/// when the walk meets it. A failed walk sends no end, and its error is
/// the answer.
fn walk_put_inputs(
    root: &Path,
    inputs: &tokio::sync::mpsc::Sender<FilePutInput>,
    skips: &tokio::sync::mpsc::Sender<LocalSkip>,
) -> Result<(), ClientError> {
    let (items_tx, mut items_rx) = tokio::sync::mpsc::channel(4);
    let walk_root = root.to_path_buf();
    let walker = std::thread::spawn(move || lptr_cap_files::walk_tree(&walk_root, &items_tx));
    let mut data: Vec<u8> = Vec::new();
    let flush = |data: &mut Vec<u8>| -> bool {
        data.is_empty()
            || inputs
                .blocking_send(FilePutInput::Chunk {
                    data: std::mem::take(data),
                })
                .is_ok()
    };
    while let Some(message) = items_rx.blocking_recv() {
        match message {
            FilesMsg::Chunk { data: chunk } => {
                if data.len() + chunk.len() > MAX_PUT_INPUT_DATA && !flush(&mut data) {
                    break;
                }
                data.extend_from_slice(&chunk);
            }
            FilesMsg::Skipped { rel, reason } => {
                if skips.blocking_send((rel.0, reason)).is_err() {
                    break;
                }
            }
            FilesMsg::TreeEnd { .. } => {}
            other => {
                if !flush(&mut data) {
                    break;
                }
                if let Some(input) = walk_input(other)
                    && inputs.blocking_send(input).is_err()
                {
                    break;
                }
            }
        }
    }
    drop(items_rx);
    match walker.join() {
        Ok(Ok(())) => {}
        Ok(Err(error)) => return Err(file_error(&error)),
        Err(_) => return Err(local_error(lptr_ipc::ERR_IO_ERROR, root)),
    }
    let _ = inputs.blocking_send(FilePutInput::Done {});
    Ok(())
}

/// Run `file put --recursive`: copy one local folder tree to a Point.
///
/// The Target applies the copy-by-name rule with the base name of the
/// local folder. Each file goes to a temporary file of its own and
/// takes its name after its hash matches. The Target answers each
/// entry, and each answer prints when it arrives. A conflict or a
/// rejected name gives exit 1. A local special file is skipped and
/// listed. A failed local walk ends the command at once with its error.
async fn run_put_tree(
    cat: &Catalog,
    data_dir: &Path,
    args: PutArgs,
) -> Result<GetEnd, ClientError> {
    let local = PathBuf::from(&args.local);
    let meta = std::fs::metadata(&local).map_err(|error| local_io_error(&error, &local))?;
    if !meta.is_dir() {
        return Err(local_error(lptr_ipc::ERR_NOT_A_FOLDER, &local));
    }
    let name = tree_destination(&args.local, None)?;
    let params = lptr_ipc::encode_body(&FilePutParams {
        point: args.point,
        path: args.remote,
        name: name.to_string_lossy().into_owned(),
        overwrite: args.overwrite,
        size: None,
        mode: meta.permissions().mode() & RECEIVED_MODE_BITS,
        mtime: String::new(),
        network: args.network,
        recursive: true,
    })
    .map_err(|error| ClientError::Protocol(error.to_string()))?;
    let (reader, mut writer) = client::open_connection(data_dir).await?;
    let (interrupt, mut stop) = on_interrupt(|| {});
    client::send_request(&mut writer, CMD_FILE_PUT, &params).await?;
    let mut messages = client::spawn_server_reader(reader);
    let secs =
        client::first_reply_deadline(CMD_FILE_PUT).unwrap_or(client::FILES_FIRST_READ_TIMEOUT_SECS);
    let first = tokio::select! {
        Ok(()) = &mut stop => {
            interrupt.abort();
            return Ok(GetEnd::Interrupted);
        }
        first = tokio::time::timeout(Duration::from_secs(secs), messages.recv()) => first
            .map_err(|_| ClientError::NoReply(secs))?,
    };
    match first {
        Some(Ok(lptr_ipc::ServerMsg::Update { body })) => {
            let update: FilePutUpdate = lptr_ipc::decode_body(&body)
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
            if update != (FilePutUpdate::Ready {}) {
                return Err(ClientError::Protocol(
                    "a put update out of order".to_string(),
                ));
            }
        }
        other => return Err(put_stopped(other)),
    }
    // One task sends the inputs. This task reads the answers at the
    // same time, so neither end waits for the other.
    let (inputs_tx, mut inputs_rx) = tokio::sync::mpsc::channel(1);
    let (skips_tx, mut skips_rx) = tokio::sync::mpsc::channel(16);
    let mut walker =
        tokio::task::spawn_blocking(move || walk_put_inputs(&local, &inputs_tx, &skips_tx));
    // A test build can hold the steps until the first answer. The queue
    // then has room for the whole tree, so the sender never waits.
    #[cfg(feature = "test-util")]
    let mut hold_steps = std::env::var_os(client::PUT_TREE_HOLD_STEPS_VAR).is_some();
    #[cfg(not(feature = "test-util"))]
    let mut hold_steps = false;
    let step_queue = if hold_steps {
        STEP_QUEUE * 256
    } else {
        STEP_QUEUE
    };
    // The sender passes its steps to this task, which draws the
    // progress of each file.
    let (steps_tx, mut steps_rx) = tokio::sync::mpsc::channel(step_queue);
    let sender = tokio::spawn(async move {
        while let Some(input) = inputs_rx.recv().await {
            if let Some(step) = PutStep::before(&input) {
                // A closed queue means that the answer loop ended.
                let _ = steps_tx.send(step).await;
            }
            let sent = match &input {
                FilePutInput::Chunk { data } => data.len(),
                _ => 0,
            };
            let body = lptr_ipc::encode_body(&input)
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
            client::send_input(&mut writer, body).await?;
            if sent > 0 {
                let _ = steps_tx.send(PutStep::Bytes(sent)).await;
            }
        }
        Ok::<_, ClientError>(writer)
    });
    let mut out = TreeOutput::new(cat, args.json);
    let mut progress = TreeProgress::new(cat, args.json);
    // The entries that the Target did not write, as they arrived. The
    // final counts of the Target must match them.
    let mut refused = 0u64;
    let (mut walked, mut skips_open, mut steps_open) = (false, true, true);
    let ended = loop {
        let message = tokio::select! {
            Ok(()) = &mut stop => break None,
            step = steps_rx.recv(), if steps_open && !hold_steps => {
                match step {
                    Some(step) => progress.step(step),
                    None => steps_open = false,
                }
                continue;
            }
            walk = &mut walker, if !walked => {
                walked = true;
                match walk {
                    Ok(Ok(())) => continue,
                    // A failed walk ends the command at once. The drop
                    // of the connection ends the stream, and the Target
                    // deletes its temporary file.
                    Ok(Err(error)) => {
                        interrupt.abort();
                        sender.abort();
                        return Err(error);
                    }
                    Err(_) => {
                        interrupt.abort();
                        sender.abort();
                        return Err(ClientError::Protocol("the local walk failed".to_string()));
                    }
                }
            }
            skip = skips_rx.recv(), if skips_open => {
                match skip {
                    Some((rel, reason)) => {
                        progress.make_room(&rel);
                        out.line(&rel, EntryKind::Other, STATUS_SKIPPED, Some(&reason));
                    }
                    None => skips_open = false,
                }
                continue;
            }
            message = messages.recv() => message,
        };
        match message {
            Some(Ok(lptr_ipc::ServerMsg::Update { body })) => {
                let update: FilePutUpdate = lptr_ipc::decode_body(&body)
                    .map_err(|error| ClientError::Protocol(error.to_string()))?;
                if let FilePutUpdate::EntryResult {
                    rel,
                    status,
                    reason,
                } = update
                {
                    hold_steps = false;
                    // The steps of the entry are in the queue now, so
                    // its progress comes before its answer.
                    while let Ok(step) = steps_rx.try_recv() {
                        progress.step(step);
                    }
                    if status != STATUS_WRITTEN {
                        refused += 1;
                        progress.make_room(&rel);
                    }
                    // The Target names no kind. A written entry counts
                    // as a file only in the final of the Target.
                    out.line(&rel, EntryKind::Other, &status, reason.as_deref());
                }
            }
            other => break Some(other),
        }
    };
    interrupt.abort();
    sender.abort();
    while let Ok(step) = steps_rx.try_recv() {
        progress.step(step);
    }
    // A line that an error or a stop cut short ends here.
    drop(progress);
    let Some(final_message) = ended else {
        return Ok(GetEnd::Interrupted);
    };
    let body = match final_message {
        Some(Ok(lptr_ipc::ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        })) => body,
        other => return Err(put_stopped(other)),
    };
    let result: FileTreeWritten =
        lptr_ipc::decode_body(&body).map_err(|error| ClientError::Protocol(error.to_string()))?;
    if result.skipped.saturating_add(result.rejected) != refused {
        return Err(tree_counts_differ());
    }
    // The walk sent its end before the final, so its skipped entries
    // are in the queue now.
    if !walked {
        walker
            .await
            .map_err(|_| ClientError::Protocol("the local walk failed".to_string()))??;
    }
    while let Ok((rel, reason)) = skips_rx.try_recv() {
        out.line(&rel, EntryKind::Other, STATUS_SKIPPED, Some(&reason));
    }
    Ok(out.end(result.files))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One entry for the cases.
    fn entry(name: &str, kind: &str, size: u64, mtime: &str) -> FileEntry {
        FileEntry {
            name: name.as_bytes().to_vec(),
            kind: kind.to_string(),
            size,
            mtime: mtime.to_string(),
            mode: 0o644,
            hidden: name.starts_with('.'),
            target: None,
        }
    }

    /// The names of a sorted list.
    fn names(entries: &[FileEntry]) -> Vec<String> {
        entries
            .iter()
            .map(|entry| String::from_utf8_lossy(&entry.name).into_owned())
            .collect()
    }

    /// The folders come first in every order. The key orders each group,
    /// and the reverse flips the order inside each group.
    ///
    /// Falsification: sort by the key alone, without the group. A file
    /// then comes before a folder, and the test goes RED.
    #[test]
    fn sort_keeps_folders_first() {
        let list = vec![
            entry("b.txt", "file", 30, "2026-01-02T00:00:00Z"),
            entry("Zdir", "folder", 4096, "2026-01-01T00:00:00Z"),
            entry("a.txt", "file", 10, "2026-01-03T00:00:00Z"),
            entry("l", "link", 5, "2026-01-01T00:00:00.5Z"),
            entry("adir", "folder", 4096, "2026-01-05T00:00:00Z"),
            entry("C.txt", "file", 10, "2026-01-01T00:00:00Z"),
        ];
        let sorted = |key, reverse| {
            let mut copy = list.clone();
            sort_entries(&mut copy, key, reverse);
            names(&copy)
        };
        assert_eq!(
            sorted(SortKey::Name, false),
            ["adir", "Zdir", "a.txt", "b.txt", "C.txt", "l"]
        );
        assert_eq!(
            sorted(SortKey::Name, true),
            ["Zdir", "adir", "l", "C.txt", "b.txt", "a.txt"]
        );
        assert_eq!(
            sorted(SortKey::Size, false),
            ["adir", "Zdir", "l", "a.txt", "C.txt", "b.txt"]
        );
        assert_eq!(
            sorted(SortKey::Size, true),
            ["Zdir", "adir", "b.txt", "C.txt", "a.txt", "l"]
        );
        assert_eq!(
            sorted(SortKey::Modified, false),
            ["Zdir", "adir", "C.txt", "l", "b.txt", "a.txt"]
        );
        assert_eq!(
            sorted(SortKey::Kind, false),
            ["adir", "Zdir", "a.txt", "b.txt", "C.txt", "l"]
        );
        assert_eq!(
            sorted(SortKey::Kind, true),
            ["Zdir", "adir", "l", "C.txt", "b.txt", "a.txt"]
        );
    }

    /// A table larger than the pipe buffer goes to a closed pipe line by
    /// line. The write fails with a broken pipe, and nothing panics.
    ///
    /// Falsification: let `write_lines` panic at a failed write, as
    /// `print!` does. The write to the closed pipe then panics, and the
    /// test goes RED.
    #[test]
    fn a_large_table_ends_quietly_on_a_closed_pipe() {
        let cat = Catalog::load(&["en".parse().expect("a locale tag")]);
        let list: Vec<FileEntry> = (0..20_000)
            .map(|index| {
                entry(
                    &format!("{index:05}-{}", "n".repeat(120)),
                    "file",
                    1,
                    "2026-01-02T00:00:00Z",
                )
            })
            .collect();
        let table = ls_table(&cat, &list, false);
        let bytes: usize = table.iter().map(|line| line.len() + 1).sum();
        assert!(bytes > 1_000_000, "the table passes the pipe buffer");
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        drop(reader);
        let written = lptr::output::write_lines(&mut writer, table);
        assert_eq!(
            written.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::BrokenPipe)
        );
    }

    /// The progress line always ends. An empty file draws the last state
    /// and ends the line. A transfer that ends early ends its line, so an
    /// error starts on a line of its own.
    ///
    /// Falsification: let `finish` draw only after a byte. The line of
    /// the empty file is then missing, and the test goes RED.
    #[test]
    fn the_progress_line_always_ends() {
        let cat = Catalog::load(&["en".parse().expect("a locale tag")]);
        let mut empty = Vec::new();
        Progress::to(&cat, Some(&mut empty)).finish();
        let text = String::from_utf8(empty).expect("UTF-8");
        assert!(text.starts_with("\r0/0 bytes"), "{text:?}");
        assert!(text.ends_with('\n'), "{text:?}");

        let mut cut = Vec::new();
        {
            let mut progress = Progress::to(&cat, Some(&mut cut));
            progress.total = 100;
            progress.add(10);
        }
        let text = String::from_utf8(cut).expect("UTF-8");
        assert!(text.starts_with("\r10/100 bytes"), "{text:?}");
        assert!(text.ends_with('\n'), "an early end ends the line: {text:?}");
    }

    /// A byte that is no UTF-8 prints as an escape. A backslash of the
    /// name takes the escape of the visible form.
    ///
    /// Falsification: print the name with a lossy conversion. The byte
    /// 0xff then prints as U+FFFD, and the test goes RED.
    #[test]
    fn names_print_with_escapes() {
        assert_eq!(visible_bytes(b"plain"), "plain");
        assert_eq!(visible_bytes(b"bad\xffname"), "bad\\xffname");
        assert!(visible_bytes(b"a\x1bb").contains('\\'));
    }
}
