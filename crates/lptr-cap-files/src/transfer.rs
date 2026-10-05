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
}

impl Default for ReadHooks {
    fn default() -> Self {
        Self {
            corrupt_chunk: AtomicU64::new(0),
            hold_at: AtomicU64::new(u64::MAX),
            held: AtomicBool::new(false),
            released: AtomicBool::new(false),
            max_in_flight: AtomicU64::new(0),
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
