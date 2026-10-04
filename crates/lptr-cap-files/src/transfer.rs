//! The read of one file on a files stream.
//!
//! A blocking task opens the file, sends its head, then reads it in
//! chunks and hashes each chunk. The chunks pass one bounded queue to
//! the stream task. That task sends a chunk only while the stream has
//! credit, so the reader stops while the peer reads slowly. At the end
//! of the file the reader sends the size and the hash of every byte it
//! read. The receiver trusts that end, not the size of the head.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use lptr_ipc::{ERR_NOT_A_FILE, ERR_SPECIAL_FILE};
use sha2::{Digest, Sha256};

use crate::files_msg::{FilesMsg, MAX_CHUNK_BYTES};
use crate::fs::{FileError, format_time};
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
}

impl Default for ReadHooks {
    fn default() -> Self {
        Self {
            corrupt_chunk: AtomicU64::new(0),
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
    let reader = tokio::task::spawn_blocking(move || read_file(&path, &items_tx, &hooks));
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
