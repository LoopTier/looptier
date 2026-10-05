//! The read and the write of one file on a files stream.
//!
//! A read: a blocking task opens the file, sends its head, then reads
//! it in chunks and hashes each chunk. The chunks pass one bounded
//! queue to the stream task. That task sends a chunk only while the
//! stream has credit, so the reader stops while the peer reads slowly.
//! At the end of the file the reader sends the size and the hash of
//! every byte it read. The receiver trusts that end, not the size of
//! the head.
//!
//! A write: the stream task checks the destination and creates a
//! hidden temporary file. It answers `write_ready`, then passes each
//! chunk through one bounded queue to a blocking writer. At
//! `write_end` it compares the hash, sets the mode and the time, and
//! gives the file its name. Every other end deletes the temporary file.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use lptr_ipc::{
    ERR_EXISTS, ERR_HASH_MISMATCH, ERR_IO_ERROR, ERR_NOT_A_FILE, ERR_NOT_A_FOLDER, ERR_SPECIAL_FILE,
};
use sha2::{Digest, Sha256};

use crate::files_msg::{FilesMsg, MAX_CHUNK_BYTES, WireBytes};
use crate::fs::{FileError, format_time, parse_time, system_time};
use crate::{FilesStream, StreamGone};

/// The number of read items that wait for the stream at one time.
///
/// One chunk in the queue and one on the way bound the memory of a
/// read.
const CHUNK_QUEUE: usize = 1;

/// How long a held reader sleeps before it looks at the hold again.
const HOLD_POLL: std::time::Duration = std::time::Duration::from_millis(10);

/// The Unix mode bits that a read reports.
const MODE_BITS: u32 = 0o7777;

/// The test hooks of a read.
///
/// A Service never sets them. The tests set them through the methods
/// of the files service that the `test-hooks` feature adds.
#[derive(Debug)]
pub(crate) struct ReadHooks {
    /// The index of the chunk whose first byte flips, plus one. Zero
    /// flips no byte.
    pub(crate) corrupt_chunk: AtomicU64,
    /// The offset at which the reader holds, or `u64::MAX`.
    pub(crate) hold_at: AtomicU64,
    /// Whether a reader holds at the offset now.
    pub(crate) held: AtomicBool,
    /// Whether the hold is released.
    pub(crate) released: AtomicBool,
    /// The most bytes that a read had in flight on its stream.
    pub(crate) max_in_flight: AtomicU64,
    /// Whether a tree read adds files with unsafe names at its end.
    pub(crate) unsafe_tree_names: AtomicBool,
}

impl Default for ReadHooks {
    fn default() -> Self {
        Self {
            corrupt_chunk: AtomicU64::new(0),
            hold_at: AtomicU64::new(u64::MAX),
            held: AtomicBool::new(false),
            released: AtomicBool::new(false),
            max_in_flight: AtomicU64::new(0),
            unsafe_tree_names: AtomicBool::new(false),
        }
    }
}

/// The test hooks of a write.
///
/// A Service never sets them. The tests set them through the methods
/// of the files service that the `test-hooks` feature adds.
#[derive(Debug)]
pub(crate) struct WriteHooks {
    /// The index of the received chunk whose first byte flips, plus
    /// one. Zero flips no byte.
    pub(crate) corrupt_chunk: AtomicU64,
    /// Whether the `written` answer carries a changed hash.
    pub(crate) misreport: AtomicBool,
    /// The offset at which a write fails with `ENOSPC`, or `u64::MAX`.
    pub(crate) fail_at: AtomicU64,
    /// The offset at which the writer holds, or `u64::MAX`.
    pub(crate) hold_at: AtomicU64,
    /// Whether a writer holds at the offset now.
    pub(crate) held: AtomicBool,
    /// Whether the hold is released.
    pub(crate) released: AtomicBool,
}

impl Default for WriteHooks {
    fn default() -> Self {
        Self {
            corrupt_chunk: AtomicU64::new(0),
            misreport: AtomicBool::new(false),
            fail_at: AtomicU64::new(u64::MAX),
            hold_at: AtomicU64::new(u64::MAX),
            held: AtomicBool::new(false),
            released: AtomicBool::new(false),
        }
    }
}

/// One item of a read, from the blocking reader to the stream task.
#[derive(Debug)]
enum ReadItem {
    /// The head: the file as the reader opened it.
    Begin {
        /// The size at the open.
        size: u64,
        /// The modification time text.
        mtime: String,
        /// The Unix mode bits.
        mode: u32,
    },
    /// One chunk of bytes.
    Chunk(Vec<u8>),
    /// The end: the bytes read and their hash.
    End {
        /// The number of bytes read.
        size: u64,
        /// The SHA-256 of those bytes.
        sha256: Vec<u8>,
    },
}

/// How one read ended on this end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadEnd {
    /// The answer went out: the end, or an error.
    Answered,
    /// The peer closed the stream, or the Session ended, before the end.
    Cancelled,
}

/// Answer one read request on a stream.
///
/// The peer can close the stream at any time. The task then stops the
/// reader and answers [`ReadEnd::Cancelled`]. A body of the peer during
/// a read breaks the protocol.
pub(crate) async fn answer_read<S: FilesStream>(
    stream: &mut S,
    path: PathBuf,
    hooks: std::sync::Arc<ReadHooks>,
) -> ReadEnd {
    let (items_tx, mut items_rx) = tokio::sync::mpsc::channel(CHUNK_QUEUE);
    let read_hooks = std::sync::Arc::clone(&hooks);
    let reader = tokio::task::spawn_blocking(move || read_file(&path, &items_tx, &read_hooks));
    loop {
        let item = tokio::select! {
            item = items_rx.recv() => item,
            body = stream.recv() => {
                // The receiver drops below, so the reader stops at its
                // next chunk.
                if body.is_some() {
                    stream.report_violation().await;
                }
                return ReadEnd::Cancelled;
            }
        };
        let Some(item) = item else {
            break;
        };
        let message = match item {
            ReadItem::Begin { size, mtime, mode } => FilesMsg::ReadBegin { size, mtime, mode },
            ReadItem::Chunk(data) => FilesMsg::Chunk { data },
            ReadItem::End { size, sha256 } => FilesMsg::ReadEnd { size, sha256 },
        };
        if send_msg(stream, &message).await.is_err() {
            return ReadEnd::Cancelled;
        }
        hooks
            .max_in_flight
            .fetch_max(u64::from(stream.in_flight()), Ordering::Relaxed);
    }
    let error = match reader.await {
        Ok(Ok(())) => return ReadEnd::Answered,
        Ok(Err(error)) => error,
        Err(_) => FileError::new(lptr_ipc::ERR_IO_ERROR, &PathBuf::new()),
    };
    match crate::send_error(stream, &error).await {
        Ok(()) => ReadEnd::Answered,
        Err(StreamGone) => ReadEnd::Cancelled,
    }
}

/// Encode and send one message.
async fn send_msg<S: FilesStream>(stream: &mut S, message: &FilesMsg) -> Result<(), StreamGone> {
    let body = crate::files_msg::encode(message).map_err(|_| StreamGone)?;
    stream.send(body).await
}

/// Check that a path names a regular file.
///
/// A folder gives `not_a_file`. A FIFO, a device node, and a socket
/// give `special_file`.
fn check_kind(meta: &fs::Metadata, path: &Path) -> Result<(), FileError> {
    if meta.is_file() {
        Ok(())
    } else if meta.is_dir() {
        Err(FileError::new(ERR_NOT_A_FILE, path))
    } else {
        Err(FileError::new(ERR_SPECIAL_FILE, path))
    }
}

/// Open one regular file for a read.
///
/// The call checks the kind before the open and again on the open
/// file. The open does not block on a FIFO and takes no terminal. A
/// link is followed, as `cat` does.
fn open_file(path: &Path) -> Result<File, FileError> {
    let meta = fs::metadata(path).map_err(|error| FileError::from_io(&error, path))?;
    check_kind(&meta, path)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(|error| match error.raw_os_error() {
            // A socket refuses the open with `ENXIO`.
            Some(libc::ENXIO) => FileError::new(ERR_SPECIAL_FILE, path),
            _ => FileError::from_io(&error, path),
        })?;
    let meta = file
        .metadata()
        .map_err(|error| FileError::from_io(&error, path))?;
    check_kind(&meta, path)?;
    Ok(file)
}

/// Fill a buffer from a reader up to its length or to the end.
///
/// The answer is the number of bytes read.
fn fill(file: &mut File, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match file.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

/// Read one file and give its items to the stream task.
///
/// A closed queue stops the read: the stream is gone.
fn read_file(
    path: &Path,
    items: &tokio::sync::mpsc::Sender<ReadItem>,
    hooks: &ReadHooks,
) -> Result<(), FileError> {
    let mut file = open_file(path)?;
    let meta = file
        .metadata()
        .map_err(|error| FileError::from_io(&error, path))?;
    let nanos = u32::try_from(meta.mtime_nsec()).unwrap_or(0);
    let begin = ReadItem::Begin {
        size: meta.len(),
        mtime: format_time(meta.mtime(), nanos),
        mode: meta.mode() & MODE_BITS,
    };
    if items.blocking_send(begin).is_err() {
        return Ok(());
    }
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut index = 0u64;
    loop {
        let mut chunk = vec![0; MAX_CHUNK_BYTES];
        let read = fill(&mut file, &mut chunk).map_err(|error| FileError::from_io(&error, path))?;
        if read == 0 {
            break;
        }
        chunk.truncate(read);
        hasher.update(&chunk);
        total = total.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
        index += 1;
        apply_hooks(hooks, &mut chunk, index, total, items);
        if items.blocking_send(ReadItem::Chunk(chunk)).is_err() {
            return Ok(());
        }
    }
    let end = ReadItem::End {
        size: total,
        sha256: hasher.finalize().to_vec(),
    };
    // A closed queue needs no answer: the stream is gone.
    let _ = items.blocking_send(end);
    Ok(())
}

/// Apply the test hooks to one chunk after its hash.
///
/// A flipped byte makes the hash of the receiver differ. A hold stops
/// the reader at an offset until the test releases it, or until the
/// stream is gone.
fn apply_hooks(
    hooks: &ReadHooks,
    chunk: &mut [u8],
    index: u64,
    total: u64,
    items: &tokio::sync::mpsc::Sender<ReadItem>,
) {
    if hooks.corrupt_chunk.load(Ordering::Relaxed) == index
        && let Some(byte) = chunk.first_mut()
    {
        *byte ^= 0xff;
    }
    if total >= hooks.hold_at.load(Ordering::Relaxed) && !hooks.held.swap(true, Ordering::AcqRel) {
        while !hooks.released.load(Ordering::Acquire) && !items.is_closed() {
            std::thread::sleep(HOLD_POLL);
        }
    }
}

/// The request of one write, as the Controller sent it.
#[derive(Debug, Clone)]
pub(crate) struct WriteRequest {
    /// The resolved path of the file or of its folder.
    pub(crate) path: PathBuf,
    /// The base name of the source.
    pub(crate) name: Vec<u8>,
    /// Whether an existing file is replaced.
    pub(crate) overwrite: bool,
    /// The Unix mode bits of the source.
    pub(crate) mode: u32,
    /// The modification time text of the source.
    pub(crate) mtime: String,
}

/// How one write ended on this end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteEnd {
    /// The answer went out: `written`, or an error.
    Answered,
    /// The peer closed the stream, or the Session ended, before the end.
    Cancelled,
}

/// The mode bits that a written file keeps: the permissions alone.
///
/// The set-user-ID, set-group-ID, and sticky bits never pass.
const WRITTEN_MODE_BITS: u32 = 0o777;

/// A temporary file of a write, deleted on drop unless committed.
struct PartFile {
    /// The temporary path.
    path: PathBuf,
    /// Whether the file reached its final name.
    committed: bool,
}

impl Drop for PartFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// The destination of a write, checked before any byte.
///
/// An existing folder at the path takes the file under the base name.
/// A missing folder gives `not_found`: no folder is made. An existing
/// name gives `exists` without `overwrite`, and a folder in its place
/// gives `not_a_file`.
fn destination(request: &WriteRequest) -> Result<PathBuf, FileError> {
    use std::os::unix::ffi::OsStrExt;
    let final_path = match fs::metadata(&request.path) {
        Ok(meta) if meta.is_dir() => {
            if request.name.is_empty() {
                return Err(FileError::new(ERR_NOT_A_FILE, &request.path));
            }
            request
                .path
                .join(std::ffi::OsStr::from_bytes(&request.name))
        }
        _ => request.path.clone(),
    };
    let Some(folder) = final_path
        .parent()
        .filter(|folder| !folder.as_os_str().is_empty())
    else {
        return Err(FileError::new(ERR_NOT_A_FILE, &final_path));
    };
    let folder_meta = fs::metadata(folder).map_err(|error| FileError::from_io(&error, folder))?;
    if !folder_meta.is_dir() {
        return Err(FileError::new(ERR_NOT_A_FOLDER, folder));
    }
    if let Ok(meta) = fs::symlink_metadata(&final_path) {
        if !request.overwrite {
            return Err(FileError::new(ERR_EXISTS, &final_path));
        }
        if meta.is_dir() {
            return Err(FileError::new(ERR_NOT_A_FILE, &final_path));
        }
    }
    Ok(final_path)
}

/// Prepare one write: the destination and the temporary file.
fn prepare(request: &WriteRequest) -> Result<(PathBuf, PartFile, File), FileError> {
    let final_path = destination(request)?;
    let (path, file) = crate::fs::create_temporary(&final_path)
        .map_err(|error| FileError::from_io(&error, &final_path))?;
    let part = PartFile {
        path,
        committed: false,
    };
    Ok((final_path, part, file))
}

/// What the blocking writer gives back at the end of the chunks.
struct Written {
    /// The open file.
    file: File,
    /// The number of bytes written.
    size: u64,
    /// The SHA-256 of those bytes.
    sha256: Vec<u8>,
}

/// Write the chunks of the queue to the file and hash them.
///
/// The queue closes at the end of the chunks. A failed write ends the
/// writer with its error.
fn write_chunks(
    mut file: File,
    chunks: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
    hooks: &WriteHooks,
    final_path: &Path,
) -> Result<Written, FileError> {
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut index = 0u64;
    while let Some(mut chunk) = chunks.blocking_recv() {
        index += 1;
        if hooks.corrupt_chunk.load(Ordering::Relaxed) == index
            && let Some(byte) = chunk.first_mut()
        {
            *byte ^= 0xff;
        }
        let next = size.saturating_add(chunk.len() as u64);
        if next > hooks.fail_at.load(Ordering::Relaxed) {
            let error = io::Error::from_raw_os_error(libc::ENOSPC);
            return Err(FileError::from_io(&error, final_path));
        }
        file.write_all(&chunk)
            .map_err(|error| FileError::from_io(&error, final_path))?;
        hasher.update(&chunk);
        size = next;
        if size >= hooks.hold_at.load(Ordering::Relaxed) && !hooks.held.swap(true, Ordering::AcqRel)
        {
            while !hooks.released.load(Ordering::Acquire) && !chunks.is_closed() {
                std::thread::sleep(HOLD_POLL);
            }
        }
    }
    Ok(Written {
        file,
        size,
        sha256: hasher.finalize().to_vec(),
    })
}

/// Give the written file its mode, its time, and its final name.
///
/// The mode loses the three special bits. Without `overwrite` the name
/// is never replaced.
fn commit(
    written: &Written,
    part: &mut PartFile,
    final_path: &Path,
    request: &WriteRequest,
) -> Result<(), FileError> {
    use std::os::unix::fs::PermissionsExt;
    let failed = |error: io::Error| FileError::from_io(&error, final_path);
    written.file.sync_all().map_err(failed)?;
    if let Some(time) =
        parse_time(&request.mtime).and_then(|(secs, nanos)| system_time(secs, nanos))
    {
        written.file.set_modified(time).map_err(failed)?;
    }
    written
        .file
        .set_permissions(fs::Permissions::from_mode(request.mode & WRITTEN_MODE_BITS))
        .map_err(failed)?;
    if request.overwrite {
        fs::rename(&part.path, final_path).map_err(failed)?;
    } else {
        crate::fs::commit_no_replace(&part.path, final_path).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                FileError::new(ERR_EXISTS, final_path)
            } else {
                failed(error)
            }
        })?;
    }
    part.committed = true;
    Ok(())
}

/// Answer one write request on a stream.
///
/// The peer can close the stream at any time. The temporary file then
/// goes, and the call answers [`WriteEnd::Cancelled`]. A message out of
/// the order of a write breaks the protocol.
pub(crate) async fn answer_write<S: FilesStream>(
    stream: &mut S,
    request: WriteRequest,
    hooks: std::sync::Arc<WriteHooks>,
) -> WriteEnd {
    let checked = request.clone();
    let prepared = tokio::task::spawn_blocking(move || prepare(&checked)).await;
    let (final_path, mut part, file) = match prepared {
        Ok(Ok(prepared)) => prepared,
        Ok(Err(error)) => {
            log_write_end(0, error.code);
            return answer_error(stream, &error).await;
        }
        Err(_) => {
            let error = FileError::new(ERR_IO_ERROR, &request.path);
            return answer_error(stream, &error).await;
        }
    };
    if send_msg(stream, &FilesMsg::WriteReady {}).await.is_err() {
        return WriteEnd::Cancelled;
    }
    let (chunks_tx, mut chunks_rx) = tokio::sync::mpsc::channel(CHUNK_QUEUE);
    let misreport = AtomicBool::new(hooks.misreport.load(Ordering::Relaxed));
    let writer_path = final_path.clone();
    let writer = tokio::task::spawn_blocking(move || {
        write_chunks(file, &mut chunks_rx, &hooks, &writer_path)
    });
    let mut chunks = 0u64;
    let expected = loop {
        let Some(body) = stream.recv().await else {
            log_write_end(chunks, "cancelled");
            return WriteEnd::Cancelled;
        };
        match crate::files_msg::decode(&body) {
            Ok(FilesMsg::Chunk { data }) => {
                chunks += 1;
                // A slow writer holds this send. The close of the stream
                // ends the wait, and the temporary file goes at once.
                let sent = tokio::select! {
                    sent = chunks_tx.send(data) => sent,
                    () = stream.closed() => {
                        log_write_end(chunks, "cancelled");
                        return WriteEnd::Cancelled;
                    }
                };
                // A writer that failed has dropped its queue. Its error
                // is the answer.
                if sent.is_err() {
                    break None;
                }
            }
            Ok(FilesMsg::WriteEnd { sha256 }) => break Some(sha256),
            _ => {
                stream.report_violation().await;
                log_write_end(chunks, "violation");
                return WriteEnd::Cancelled;
            }
        }
    };
    drop(chunks_tx);
    // The writer can still hold the last chunks. The close of the
    // stream ends this wait too.
    let finished = tokio::select! {
        finished = writer => finished,
        () = stream.closed() => {
            log_write_end(chunks, "cancelled");
            return WriteEnd::Cancelled;
        }
    };
    // Every error below deletes the temporary file before the answer.
    let written = match finished {
        Ok(Ok(written)) => written,
        Ok(Err(error)) => {
            log_write_end(chunks, error.code);
            drop(part);
            return answer_error(stream, &error).await;
        }
        Err(_) => {
            drop(part);
            let error = FileError::new(ERR_IO_ERROR, &final_path);
            return answer_error(stream, &error).await;
        }
    };
    let Some(expected) = expected else {
        // The queue closed while the writer still ran. Only an error
        // closes it, so the answer is an error of the system.
        drop(part);
        let error = FileError::new(ERR_IO_ERROR, &final_path);
        return answer_error(stream, &error).await;
    };
    if expected != written.sha256 {
        log_write_end(chunks, ERR_HASH_MISMATCH);
        drop(part);
        let error = FileError::new(ERR_HASH_MISMATCH, &final_path);
        return answer_error(stream, &error).await;
    }
    let target = final_path.clone();
    let committed = tokio::task::spawn_blocking(move || {
        let result = commit(&written, &mut part, &target, &request);
        (result, written.size, written.sha256)
    })
    .await;
    let (size, sha256) = match committed {
        Ok((Ok(()), size, sha256)) => (size, sha256),
        Ok((Err(error), ..)) => {
            log_write_end(chunks, error.code);
            return answer_error(stream, &error).await;
        }
        Err(_) => {
            let error = FileError::new(ERR_IO_ERROR, &final_path);
            return answer_error(stream, &error).await;
        }
    };
    log_write_end(chunks, "written");
    let mut sha256 = sha256;
    if misreport.load(Ordering::Relaxed)
        && let Some(byte) = sha256.first_mut()
    {
        *byte ^= 0xff;
    }
    let message = FilesMsg::Written {
        path: WireBytes(final_path.into_os_string().into_encoded_bytes()),
        size,
        sha256,
    };
    match send_msg(stream, &message).await {
        Ok(()) => WriteEnd::Answered,
        Err(StreamGone) => WriteEnd::Cancelled,
    }
}

/// Send the error of a write. A stream that is gone cancels the write.
async fn answer_error<S: FilesStream>(stream: &mut S, error: &FileError) -> WriteEnd {
    match crate::send_error(stream, error).await {
        Ok(()) => WriteEnd::Answered,
        Err(StreamGone) => WriteEnd::Cancelled,
    }
}

/// Log the end of one write with its count of received chunks.
fn log_write_end(chunks: u64, outcome: &str) {
    tracing::info!(chunks, outcome, "files write ended");
}

/// The bytes of a `tree_end` body that the list of skipped entries may
/// take. The rest of the body holds the map around the list.
const SKIPPED_LIST_BYTES: usize = crate::files_msg::MAX_BODY_BYTES - 1_024;

/// Answer one tree read request on a stream.
///
/// A blocking task walks the tree and gives each message to the stream
/// task through one bounded queue. The stream task sends a message only
/// while the stream has credit. The walk thus stops while the peer reads
/// slowly. The peer can close the stream at any time. The task then
/// stops the walk and answers [`ReadEnd::Cancelled`].
pub(crate) async fn answer_tree_read<S: FilesStream>(
    stream: &mut S,
    root: PathBuf,
    hooks: std::sync::Arc<ReadHooks>,
) -> ReadEnd {
    let (items_tx, mut items_rx) = tokio::sync::mpsc::channel(CHUNK_QUEUE);
    let unsafe_names = hooks.unsafe_tree_names.load(Ordering::Relaxed);
    let walker = tokio::task::spawn_blocking(move || walk_tree(&root, &items_tx, unsafe_names));
    loop {
        let item = tokio::select! {
            item = items_rx.recv() => item,
            body = stream.recv() => {
                if body.is_some() {
                    stream.report_violation().await;
                }
                return ReadEnd::Cancelled;
            }
        };
        let Some(message) = item else {
            break;
        };
        if send_msg(stream, &message).await.is_err() {
            return ReadEnd::Cancelled;
        }
    }
    let error = match walker.await {
        Ok(Ok(())) => return ReadEnd::Answered,
        Ok(Err(error)) => error,
        Err(_) => FileError::new(ERR_IO_ERROR, &PathBuf::new()),
    };
    match crate::send_error(stream, &error).await {
        Ok(()) => ReadEnd::Answered,
        Err(StreamGone) => ReadEnd::Cancelled,
    }
}

/// Join a relative path and one name with `/`.
fn join_rel(rel: &[u8], name: &[u8]) -> Vec<u8> {
    let mut joined = Vec::with_capacity(rel.len() + 1 + name.len());
    if !rel.is_empty() {
        joined.extend_from_slice(rel);
        joined.push(b'/');
    }
    joined.extend_from_slice(name);
    joined
}

/// The entry message of one walked path.
fn tree_entry(
    rel: &[u8],
    kind: crate::files_msg::EntryKind,
    meta: &fs::Metadata,
    target: Option<Vec<u8>>,
) -> FilesMsg {
    let nanos = u32::try_from(meta.mtime_nsec()).unwrap_or(0);
    FilesMsg::TreeEntry {
        rel: WireBytes(rel.to_vec()),
        kind,
        size: meta.len(),
        mode: meta.mode() & MODE_BITS,
        mtime: format_time(meta.mtime(), nanos),
        target: target.map(WireBytes),
    }
}

/// Open one regular file of a tree for a read.
///
/// The walk saw a regular file. The open never follows a link, so a
/// file that became a link in the meantime fails.
fn open_tree_file(path: &Path) -> Result<File, FileError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| FileError::from_io(&error, path))?;
    let meta = file
        .metadata()
        .map_err(|error| FileError::from_io(&error, path))?;
    check_kind(&meta, path)?;
    Ok(file)
}

/// Send the entry, the chunks, and the end of one file of a tree.
///
/// The answer is `false` when the queue closed: the stream is gone.
fn send_tree_file(
    mut file: File,
    path: &Path,
    rel: &[u8],
    items: &tokio::sync::mpsc::Sender<FilesMsg>,
) -> Result<bool, FileError> {
    let meta = file
        .metadata()
        .map_err(|error| FileError::from_io(&error, path))?;
    let entry = tree_entry(rel, crate::files_msg::EntryKind::File, &meta, None);
    if items.blocking_send(entry).is_err() {
        return Ok(false);
    }
    let mut hasher = Sha256::new();
    loop {
        let mut chunk = vec![0; MAX_CHUNK_BYTES];
        let read = fill(&mut file, &mut chunk).map_err(|error| FileError::from_io(&error, path))?;
        if read == 0 {
            break;
        }
        chunk.truncate(read);
        hasher.update(&chunk);
        if items
            .blocking_send(FilesMsg::Chunk { data: chunk })
            .is_err()
        {
            return Ok(false);
        }
    }
    let end = FilesMsg::FileEnd {
        rel: WireBytes(rel.to_vec()),
        sha256: hasher.finalize().to_vec(),
    };
    Ok(items.blocking_send(end).is_ok())
}

/// The unsafe names that the test hook of a tree read sends.
const UNSAFE_TREE_NAMES: [&[u8]; 5] =
    [b"../x", b"/etc/x", b"a/../../x", b"bad\0name", &[b'n'; 300]];

/// Send one file with an unsafe name, for the test hook.
///
/// The answer is `false` when the queue closed.
fn send_unsafe_file(rel: &[u8], items: &tokio::sync::mpsc::Sender<FilesMsg>) -> bool {
    let data = b"outside".to_vec();
    let entry = FilesMsg::TreeEntry {
        rel: WireBytes(rel.to_vec()),
        kind: crate::files_msg::EntryKind::File,
        size: data.len() as u64,
        mode: 0o644,
        mtime: format_time(0, 0),
        target: None,
    };
    let end = FilesMsg::FileEnd {
        rel: WireBytes(rel.to_vec()),
        sha256: Sha256::digest(&data).to_vec(),
    };
    items.blocking_send(entry).is_ok()
        && items.blocking_send(FilesMsg::Chunk { data }).is_ok()
        && items.blocking_send(end).is_ok()
}

/// Walk one folder tree and give its messages to the stream task.
///
/// Each folder sends its entry before its content. A link sends its
/// target text and is never followed. A FIFO, a device node, a socket,
/// and a path that does not open are skipped and listed. A failed read
/// inside a file ends the whole walk with its error. A closed queue
/// stops the walk: the stream is gone.
///
/// The test hook `unsafe_names` adds files with unsafe names at the end.
pub(crate) fn walk_tree(
    root: &Path,
    items: &tokio::sync::mpsc::Sender<FilesMsg>,
    unsafe_names: bool,
) -> Result<(), FileError> {
    use crate::files_msg::{EntryKind, Skipped};
    use std::os::unix::ffi::OsStrExt;
    let meta = fs::metadata(root).map_err(|error| FileError::from_io(&error, root))?;
    if !meta.is_dir() {
        return Err(FileError::new(ERR_NOT_A_FOLDER, root));
    }
    let mut files = 0u64;
    let mut skipped = Vec::new();
    let mut skip = |rel: &[u8], code: &str| {
        skipped.push(Skipped {
            rel: WireBytes(rel.to_vec()),
            reason: code.to_string(),
        });
    };
    let mut folders = vec![(root.to_path_buf(), Vec::new())];
    while let Some((folder, rel)) = folders.pop() {
        let mut names: Vec<std::ffi::OsString> = match fs::read_dir(&folder) {
            Ok(read) => read
                .filter_map(Result::ok)
                .map(|entry| entry.file_name())
                .collect(),
            Err(error) => {
                skip(&rel, FileError::from_io(&error, &folder).code);
                continue;
            }
        };
        names.sort();
        let mut inner = Vec::new();
        for name in names {
            let path = folder.join(&name);
            let child = join_rel(&rel, name.as_bytes());
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(error) => {
                    skip(&child, FileError::from_io(&error, &path).code);
                    continue;
                }
            };
            let kind = meta.file_type();
            let message = if kind.is_dir() {
                inner.push((path, child.clone()));
                tree_entry(&child, EntryKind::Folder, &meta, None)
            } else if kind.is_symlink() {
                match fs::read_link(&path) {
                    Ok(target) => {
                        let target = target.into_os_string().into_encoded_bytes();
                        tree_entry(&child, EntryKind::Link, &meta, Some(target))
                    }
                    Err(error) => {
                        skip(&child, FileError::from_io(&error, &path).code);
                        continue;
                    }
                }
            } else if kind.is_file() {
                match open_tree_file(&path) {
                    Ok(file) => {
                        if !send_tree_file(file, &path, &child, items)? {
                            return Ok(());
                        }
                        files += 1;
                    }
                    Err(error) => skip(&child, error.code),
                }
                continue;
            } else {
                skip(&child, ERR_SPECIAL_FILE);
                continue;
            };
            if items.blocking_send(message).is_err() {
                return Ok(());
            }
        }
        // The first name of the folder comes off the stack first.
        folders.extend(inner.into_iter().rev());
    }
    if unsafe_names {
        for rel in UNSAFE_TREE_NAMES {
            if !send_unsafe_file(rel, items) {
                return Ok(());
            }
        }
    }
    // The list keeps the entries that fit in one body.
    let mut room = SKIPPED_LIST_BYTES;
    skipped.retain(|entry| {
        let cost = entry.rel.len() + entry.reason.len() + 32;
        let keep = cost <= room;
        room = room.saturating_sub(cost);
        keep
    });
    // A closed queue needs no answer: the stream is gone.
    let _ = items.blocking_send(FilesMsg::TreeEnd { files, skipped });
    Ok(())
}

/// The status of a written tree entry.
pub const STATUS_WRITTEN: &str = "written";

/// The status of a skipped tree entry.
pub const STATUS_SKIPPED: &str = "skipped";

/// The status of a rejected tree entry.
pub const STATUS_REJECTED: &str = "rejected";

/// The request of one tree write, as the Controller sent it.
#[derive(Debug, Clone)]
pub(crate) struct TreeWriteRequest {
    /// The resolved path of the destination.
    pub(crate) path: PathBuf,
    /// The base name of the source folder.
    pub(crate) name: Vec<u8>,
    /// Whether an existing file or link is replaced.
    pub(crate) overwrite: bool,
}

/// The local root of a tree write: the copy-by-name rule.
///
/// An existing folder takes the tree under the base name of the source.
/// Every other path becomes the copy. Its folder must exist: no folder
/// is made above the root.
fn tree_root(request: &TreeWriteRequest) -> Result<PathBuf, FileError> {
    use std::os::unix::ffi::OsStrExt;
    let root = match fs::metadata(&request.path) {
        Ok(meta) if meta.is_dir() => {
            if !crate::fs::safe_relative(&request.name) || request.name.contains(&b'/') {
                return Err(FileError::new(lptr_ipc::ERR_NAME_INVALID, &request.path));
            }
            request
                .path
                .join(std::ffi::OsStr::from_bytes(&request.name))
        }
        _ => request.path.clone(),
    };
    match fs::symlink_metadata(&root) {
        Ok(meta) if meta.is_dir() => Ok(root),
        Ok(_) => Err(FileError::new(ERR_EXISTS, &root)),
        Err(_) => {
            fs::create_dir(&root).map_err(|error| FileError::from_io(&error, &root))?;
            Ok(root)
        }
    }
}

/// The file of a tree write that takes chunks now.
struct TreePart {
    /// The path of the file, relative to the root.
    rel: Vec<u8>,
    /// The final path.
    path: PathBuf,
    /// The temporary file, deleted on drop unless committed.
    part: PartFile,
    /// The open temporary file.
    file: File,
    /// The hash of the written bytes.
    hasher: Sha256,
    /// The mode and the time of the source.
    request: WriteRequest,
}

/// The counts of a tree write.
#[derive(Debug, Default)]
struct TreeCounts {
    /// The written files.
    files: u64,
    /// The skipped entries.
    skipped: u64,
    /// The rejected entries.
    rejected: u64,
}

/// Write the entries of a tree that the stream task passes on.
///
/// Each entry gets one answer on `results`. A file goes to a temporary
/// file of its own and takes its name after its hash matches. A
/// rejected or skipped file still takes its chunks, and drops them. A
/// failed write ends the whole tree with its error.
fn receive_tree(
    root: &Path,
    overwrite: bool,
    messages: &mut tokio::sync::mpsc::Receiver<FilesMsg>,
    results: &tokio::sync::mpsc::UnboundedSender<FilesMsg>,
) -> Result<TreeCounts, FileError> {
    use std::os::unix::ffi::OsStrExt;
    let mut counts = TreeCounts::default();
    let mut current: Option<TreePart> = None;
    let mut dropping = false;
    let mut folders: Vec<(PathBuf, u32, String)> = Vec::new();
    let answer = |counts: &mut TreeCounts, rel: &[u8], status: &str, reason: Option<&str>| {
        match status {
            STATUS_WRITTEN => {}
            STATUS_SKIPPED => counts.skipped += 1,
            _ => counts.rejected += 1,
        }
        let _ = results.send(FilesMsg::EntryResult {
            rel: WireBytes(rel.to_vec()),
            status: status.to_string(),
            reason: reason.map(str::to_string),
        });
    };
    while let Some(message) = messages.blocking_recv() {
        match message {
            FilesMsg::TreeEntry {
                rel,
                kind,
                mode,
                mtime,
                target,
                ..
            } => {
                if current.is_some() || dropping {
                    return Err(FileError::new(ERR_IO_ERROR, root));
                }
                let is_file = kind == crate::files_msg::EntryKind::File;
                if !crate::fs::safe_relative(&rel.0) {
                    answer(
                        &mut counts,
                        &rel.0,
                        STATUS_REJECTED,
                        Some(lptr_ipc::ERR_NAME_INVALID),
                    );
                    dropping = is_file;
                    continue;
                }
                let path = root.join(std::ffi::OsStr::from_bytes(&rel.0));
                let existing = fs::symlink_metadata(&path).ok();
                match kind {
                    crate::files_msg::EntryKind::Folder => match existing {
                        Some(meta) if meta.is_dir() => {
                            folders.push((path, mode, mtime));
                            answer(&mut counts, &rel.0, STATUS_WRITTEN, None);
                        }
                        Some(_) => answer(&mut counts, &rel.0, STATUS_SKIPPED, Some(ERR_EXISTS)),
                        None => match fs::create_dir(&path) {
                            Ok(()) => {
                                folders.push((path, mode, mtime));
                                answer(&mut counts, &rel.0, STATUS_WRITTEN, None);
                            }
                            Err(error) => {
                                let code = FileError::from_io(&error, &path).code;
                                answer(&mut counts, &rel.0, STATUS_SKIPPED, Some(code));
                            }
                        },
                    },
                    crate::files_msg::EntryKind::Link => {
                        let target = target.map(|target| target.0).unwrap_or_default();
                        if let Some(meta) = existing {
                            if !overwrite || meta.is_dir() {
                                answer(&mut counts, &rel.0, STATUS_SKIPPED, Some(ERR_EXISTS));
                                continue;
                            }
                            if let Err(error) = fs::remove_file(&path) {
                                let code = FileError::from_io(&error, &path).code;
                                answer(&mut counts, &rel.0, STATUS_SKIPPED, Some(code));
                                continue;
                            }
                        }
                        let made =
                            std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(&target), &path);
                        match made {
                            Ok(()) => answer(&mut counts, &rel.0, STATUS_WRITTEN, None),
                            Err(error) => {
                                let code = FileError::from_io(&error, &path).code;
                                answer(&mut counts, &rel.0, STATUS_SKIPPED, Some(code));
                            }
                        }
                    }
                    crate::files_msg::EntryKind::File => {
                        let blocked = match &existing {
                            Some(meta) if meta.is_dir() => Some(ERR_NOT_A_FILE),
                            Some(_) if !overwrite => Some(ERR_EXISTS),
                            _ => None,
                        };
                        if let Some(code) = blocked {
                            answer(&mut counts, &rel.0, STATUS_SKIPPED, Some(code));
                            dropping = true;
                            continue;
                        }
                        match crate::fs::create_temporary(&path) {
                            Ok((temporary, file)) => {
                                current = Some(TreePart {
                                    rel: rel.0.clone(),
                                    path: path.clone(),
                                    part: PartFile {
                                        path: temporary,
                                        committed: false,
                                    },
                                    file,
                                    hasher: Sha256::new(),
                                    request: WriteRequest {
                                        path,
                                        name: Vec::new(),
                                        overwrite,
                                        mode,
                                        mtime,
                                    },
                                });
                            }
                            Err(error) => {
                                let code = FileError::from_io(&error, &path).code;
                                answer(&mut counts, &rel.0, STATUS_SKIPPED, Some(code));
                                dropping = true;
                            }
                        }
                    }
                    crate::files_msg::EntryKind::Other => {
                        answer(&mut counts, &rel.0, STATUS_SKIPPED, Some(ERR_SPECIAL_FILE));
                    }
                }
            }
            FilesMsg::Chunk { data } => {
                if dropping {
                    continue;
                }
                let Some(part) = current.as_mut() else {
                    return Err(FileError::new(ERR_IO_ERROR, root));
                };
                part.file
                    .write_all(&data)
                    .map_err(|error| FileError::from_io(&error, &part.path))?;
                part.hasher.update(&data);
            }
            FilesMsg::FileEnd { rel, sha256 } => {
                if dropping {
                    dropping = false;
                    continue;
                }
                let Some(mut part) = current.take() else {
                    return Err(FileError::new(ERR_IO_ERROR, root));
                };
                let hash = part.hasher.finalize_reset().to_vec();
                if part.rel != rel.0 || hash != sha256 {
                    return Err(FileError::new(ERR_HASH_MISMATCH, &part.path));
                }
                let written = Written {
                    file: part.file,
                    size: 0,
                    sha256: hash,
                };
                match commit(&written, &mut part.part, &part.path, &part.request) {
                    Ok(()) => {
                        counts.files += 1;
                        answer(&mut counts, &rel.0, STATUS_WRITTEN, None);
                    }
                    Err(error) => answer(&mut counts, &rel.0, STATUS_SKIPPED, Some(error.code)),
                }
            }
            FilesMsg::TreeDone {} => {
                if current.is_some() || dropping {
                    return Err(FileError::new(ERR_IO_ERROR, root));
                }
                finish_folders(&folders);
                return Ok(counts);
            }
            _ => return Err(FileError::new(ERR_IO_ERROR, root)),
        }
    }
    // The queue closed before the end: the stream is gone.
    Err(FileError::new(ERR_IO_ERROR, root))
}

/// Give every received folder its mode and its time, the deepest first.
fn finish_folders(folders: &[(PathBuf, u32, String)]) {
    use std::os::unix::fs::PermissionsExt;
    for (path, mode, mtime) in folders.iter().rev() {
        if let Some(time) = parse_time(mtime).and_then(|(secs, nanos)| system_time(secs, nanos))
            && let Ok(folder) = File::open(path)
        {
            let _ = folder.set_modified(time);
        }
        let mode = fs::Permissions::from_mode(mode & WRITTEN_MODE_BITS);
        let _ = fs::set_permissions(path, mode);
    }
}

/// Answer one tree write request on a stream.
///
/// The stream task checks the root. It then passes each message of the
/// peer through one bounded queue to a blocking writer. The answers of
/// the writer go back on the stream as they come. The close of the
/// stream ends every wait, and the temporary file of the current file
/// then goes. `tree_done` ends the entries, and `tree_written` answers.
pub(crate) async fn answer_tree_write<S: FilesStream>(
    stream: &mut S,
    request: TreeWriteRequest,
) -> WriteEnd {
    let checked = request.clone();
    let root = match tokio::task::spawn_blocking(move || tree_root(&checked)).await {
        Ok(Ok(root)) => root,
        Ok(Err(error)) => return answer_error(stream, &error).await,
        Err(_) => {
            let error = FileError::new(ERR_IO_ERROR, &request.path);
            return answer_error(stream, &error).await;
        }
    };
    let (messages_tx, mut messages_rx) = tokio::sync::mpsc::channel(CHUNK_QUEUE);
    let (results_tx, mut results_rx) = tokio::sync::mpsc::unbounded_channel();
    let overwrite = request.overwrite;
    let writer = tokio::task::spawn_blocking(move || {
        receive_tree(&root, overwrite, &mut messages_rx, &results_tx)
    });
    let mut messages_tx = Some(messages_tx);
    loop {
        let open = messages_tx.is_some();
        // After `tree_done` the task only waits for the close.
        let peer = async {
            if open {
                Some(stream.recv().await)
            } else {
                stream.closed().await;
                None
            }
        };
        tokio::select! {
            biased;
            result = results_rx.recv() => {
                let Some(result) = result else { break };
                if send_msg(stream, &result).await.is_err() {
                    return WriteEnd::Cancelled;
                }
            }
            peer = peer => {
                let Some(Some(body)) = peer else {
                    return WriteEnd::Cancelled;
                };
                let message = match crate::files_msg::decode(&body) {
                    Ok(message @ (FilesMsg::TreeEntry { .. }
                    | FilesMsg::Chunk { .. }
                    | FilesMsg::FileEnd { .. }
                    | FilesMsg::TreeDone {})) => message,
                    _ => {
                        stream.report_violation().await;
                        return WriteEnd::Cancelled;
                    }
                };
                let done = matches!(message, FilesMsg::TreeDone {});
                let Some(sender) = messages_tx.as_ref() else { continue };
                // A slow writer holds this send. The close of the stream
                // ends the wait.
                let sent = tokio::select! {
                    sent = sender.send(message) => sent,
                    () = stream.closed() => return WriteEnd::Cancelled,
                };
                // A writer that failed has dropped its queue. Its error
                // is the answer.
                if sent.is_err() || done {
                    messages_tx = None;
                }
            }
        }
    }
    let counts = match writer.await {
        Ok(Ok(counts)) => counts,
        Ok(Err(error)) => return answer_error(stream, &error).await,
        Err(_) => {
            let error = FileError::new(ERR_IO_ERROR, &request.path);
            return answer_error(stream, &error).await;
        }
    };
    let message = FilesMsg::TreeWritten {
        files: counts.files,
        skipped: counts.skipped,
        rejected: counts.rejected,
    };
    match send_msg(stream, &message).await {
        Ok(()) => WriteEnd::Answered,
        Err(StreamGone) => WriteEnd::Cancelled,
    }
}
