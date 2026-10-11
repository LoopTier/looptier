//! The files capability of LoopTier.
//!
//! A Controller works with the files of a Target over one `files` stream
//! per command. [`files_msg`] holds the messages of that stream. [`fs`]
//! holds the file system work: the path rule, the entry reader, and the
//! error mapping. The `transfer` module reads one file in chunks with
//! its hash. [`FilesService`] serves one admitted stream: it reads the
//! one request, runs the file work on the blocking pool, and sends the
//! answer while the stream has credit.
//!
//! The Service holds the stream gate and the provider registry. It gives
//! each admitted stream to [`FilesService::serve`] through the
//! [`FilesStream`] trait, so this crate needs no part of the Service.

pub mod files_msg;
pub mod fs;
mod manage;
mod transfer;
pub mod tree;

use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::files_msg::{Entry, FilesMsg, FilesMsgError, MAX_BODY_BYTES, WireBytes};
use crate::fs::FileError;

/// The bytes that a listing part keeps free for the head of its entry
/// list.
///
/// The head of a CBOR list grows with the count of its items. Nine bytes
/// hold the largest head.
const LIST_HEAD_RESERVE: usize = 9;

/// The number of listing parts that wait for the stream at one time.
///
/// The blocking reader of a folder stops while the stream holds no
/// credit. One part in the queue and one on the way bound the memory.
const PAGE_QUEUE: usize = 1;

/// The stream is gone: the Session ended, or the stream closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the stream is gone")]
pub struct StreamGone;

/// One admitted `files` stream, as the Service gives it.
///
/// The Service implements this trait for its stream handle. The calls
/// carry the credit rule of the Session: a send waits while the stream
/// holds no credit.
pub trait FilesStream: Send + 'static {
    /// Send one message body as one DATA frame.
    fn send(&mut self, body: Vec<u8>) -> impl Future<Output = Result<(), StreamGone>> + Send;

    /// Take the next message body of the peer.
    ///
    /// The call gives the credit of the body back to the peer. It answers
    /// nothing when the stream closed.
    fn recv(&mut self) -> impl Future<Output = Option<Vec<u8>>> + Send;

    /// Close the stream.
    fn close(&mut self) -> impl Future<Output = ()> + Send;

    /// Wait until the stream closes, and keep every body of the peer.
    ///
    /// A write calls this while its writer is slow. The call keeps the
    /// bodies that arrive for [`FilesStream::recv`] and gives no credit
    /// back for them. The peer therefore stays inside its window. The
    /// call is cancel safe. A stream without this view never answers.
    fn closed(&mut self) -> impl Future<Output = ()> + Send {
        std::future::pending()
    }

    /// The authenticated Controller of the stream.
    ///
    /// The Target Service names the peer of the Session here. The stream
    /// task puts this value into the request and drops the value that
    /// the Controller sent. A stream without that record answers nothing.
    fn controller(&self) -> Option<files_msg::ControllerInfo> {
        None
    }

    /// Report that the peer broke the protocol. The Session then closes.
    fn report_violation(&mut self) -> impl Future<Output = ()> + Send;

    /// The bytes that this end sent and the peer did not give back as
    /// credit yet.
    ///
    /// A stream without a view of its credit answers zero.
    fn in_flight(&self) -> u32 {
        0
    }
}

/// Walk one local folder tree, as the Target walks a tree read.
///
/// The messages are the root entry, the entries, the chunks, and the
/// file ends. Each skipped entry gives one `skipped` message. An entry
/// whose path below the root passes 4096 bytes is a skipped entry. One
/// `tree_end` with the counts comes last. A put of a tree sends the
/// same order. A closed queue stops the walk.
///
/// With the `test-hooks` feature the walk reads the variable
/// `LPTR_TEST_WALK_READ_ERROR`. The read of the file with that relative
/// path then fails after its first chunk.
pub fn walk_tree(
    root: &std::path::Path,
    items: &tokio::sync::mpsc::Sender<FilesMsg>,
) -> Result<(), FileError> {
    #[allow(unused_mut)]
    let mut hooks = transfer::WalkHooks::default();
    #[cfg(feature = "test-hooks")]
    {
        hooks.fail_read =
            std::env::var_os("LPTR_TEST_WALK_READ_ERROR").map(|rel| rel.into_encoded_bytes());
    }
    transfer::walk_tree(root, items, &hooks)
}

/// The files capability of one Service.
///
/// The provider registry of the Service holds it under the files
/// capability, so the stream gate admits a `files` stream. The session
/// task then gives that stream to [`FilesService::serve`].
#[derive(Debug, Default)]
pub struct FilesService {
    /// The base of a relative path, when it is not the home of the user.
    home: Mutex<Option<PathBuf>>,
    /// The number of `dir_entries_more` messages that the service sent.
    more_parts: AtomicU64,
    /// The number of reads that ended because the stream went first.
    reads_cancelled: AtomicU64,
    /// The number of writes that ended because the stream went first.
    writes_cancelled: AtomicU64,
    /// The test hooks of a read.
    read_hooks: Arc<transfer::ReadHooks>,
    /// The test hooks of a write.
    write_hooks: Arc<transfer::WriteHooks>,
    /// The wait before each entry of a removal, in milliseconds.
    #[cfg(any(test, feature = "test-hooks"))]
    removal_entry_delay_ms: AtomicU64,
    /// The wait after the end of a removal, in milliseconds.
    #[cfg(any(test, feature = "test-hooks"))]
    removal_answer_delay_ms: AtomicU64,
    /// The Controller of the last request, as the stream task set it.
    #[cfg(any(test, feature = "test-hooks"))]
    last_controller: Mutex<Option<files_msg::ControllerInfo>>,
}

impl FilesService {
    /// Build the files capability of a Service.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the base of a relative path.
    ///
    /// The Service uses the home of its user by default. A host that runs
    /// the Service in its own process, such as a test, sets another one.
    pub fn set_home(&self, home: PathBuf) {
        *self.home.lock().unwrap_or_else(PoisonError::into_inner) = Some(home);
    }

    /// The base of a relative path: the set value or the home of the
    /// Service user.
    pub fn home(&self) -> Option<PathBuf> {
        self.home
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .or_else(dirs::home_dir)
    }

    /// The number of `dir_entries_more` messages that this service sent.
    ///
    /// A listing larger than one frame body sends them. The count lets
    /// a caller see the split rule at work.
    pub fn more_parts_sent(&self) -> u64 {
        self.more_parts.load(Ordering::Relaxed)
    }

    /// The number of reads that ended because the stream went first.
    ///
    /// A Controller that cancels a read closes its stream. The count
    /// lets a caller see that this end stopped the read.
    pub fn reads_cancelled(&self) -> u64 {
        self.reads_cancelled.load(Ordering::Relaxed)
    }

    /// The number of writes that ended because the stream went first.
    ///
    /// A Controller that cancels a write, or a lost Session, closes the
    /// stream. The temporary file then goes.
    pub fn writes_cancelled(&self) -> u64 {
        self.writes_cancelled.load(Ordering::Relaxed)
    }

    /// The most bytes that a read had in flight on its stream.
    ///
    /// The credit of the stream bounds the value. The value lets a
    /// caller see that bound at work.
    pub fn max_in_flight(&self) -> u64 {
        self.read_hooks.max_in_flight.load(Ordering::Relaxed)
    }

    /// Flip the first byte of one received chunk of every later write.
    ///
    /// `index` counts the chunks of a write from one. The hash of the
    /// Controller covers the bytes before the flip, so this end finds a
    /// mismatch.
    #[cfg(feature = "test-hooks")]
    pub fn corrupt_received_chunk(&self, index: u64) {
        self.write_hooks
            .corrupt_chunk
            .store(index, Ordering::Relaxed);
    }

    /// Let every later tree read send the entries of a hostile sender
    /// at its end. Five files have unsafe names: `../x`, `/etc/x`,
    /// `a/../../x`, a name with NUL, and a name of 300 bytes. Then the
    /// link `jump` points to `..`, and the file `jump/x` follows it.
    /// Last, the skipped entry `evil` carries terminal escapes in its
    /// reason.
    #[cfg(feature = "test-hooks")]
    pub fn send_unsafe_tree_names(&self) {
        self.read_hooks
            .unsafe_tree_names
            .store(true, Ordering::Relaxed);
    }

    /// Let every later write answer `written` with a changed hash.
    ///
    /// The file itself is right. The Controller must still refuse the
    /// answer, because the two hashes differ.
    #[cfg(feature = "test-hooks")]
    pub fn misreport_written(&self) {
        self.write_hooks.misreport.store(true, Ordering::Relaxed);
    }

    /// Fail every later write with `ENOSPC` once it passes `offset`
    /// bytes.
    #[cfg(feature = "test-hooks")]
    pub fn fail_write_at(&self, offset: u64) {
        self.write_hooks.fail_at.store(offset, Ordering::Relaxed);
    }

    /// Hold the next write once it has written `offset` bytes.
    ///
    /// The writer waits until [`FilesService::release_write`] or until
    /// its stream is gone. One write holds, once. A tree write counts
    /// the bytes of all its files.
    #[cfg(feature = "test-hooks")]
    pub fn hold_write_at(&self, offset: u64) {
        self.write_hooks.held.store(false, Ordering::Release);
        self.write_hooks.released.store(false, Ordering::Release);
        self.write_hooks.hold_at.store(offset, Ordering::Relaxed);
    }

    /// Whether a write holds at the offset of
    /// [`FilesService::hold_write_at`].
    #[cfg(feature = "test-hooks")]
    pub fn write_held(&self) -> bool {
        self.write_hooks.held.load(Ordering::Acquire)
    }

    /// Let the held write go on.
    #[cfg(feature = "test-hooks")]
    pub fn release_write(&self) {
        self.write_hooks.released.store(true, Ordering::Release);
    }

    /// Flip the first byte of one chunk of every later read.
    ///
    /// `index` counts the chunks of a read from one. The hash of the
    /// read covers the bytes before the flip, so the receiver finds a
    /// mismatch.
    #[cfg(feature = "test-hooks")]
    pub fn corrupt_chunk(&self, index: u64) {
        self.read_hooks
            .corrupt_chunk
            .store(index, Ordering::Relaxed);
    }

    /// Hold the next read once it has read `offset` bytes.
    ///
    /// The reader waits until [`FilesService::release_read`] or until
    /// its stream is gone. One read holds, once.
    #[cfg(feature = "test-hooks")]
    pub fn hold_read_at(&self, offset: u64) {
        self.read_hooks.held.store(false, Ordering::Release);
        self.read_hooks.released.store(false, Ordering::Release);
        self.read_hooks.hold_at.store(offset, Ordering::Relaxed);
    }

    /// Whether a read holds at the offset of [`FilesService::hold_read_at`].
    #[cfg(feature = "test-hooks")]
    pub fn read_held(&self) -> bool {
        self.read_hooks.held.load(Ordering::Acquire)
    }

    /// Let the held read go on.
    #[cfg(feature = "test-hooks")]
    pub fn release_read(&self) {
        self.read_hooks.released.store(true, Ordering::Release);
    }

    /// Wait `delay` before each entry of every later removal.
    ///
    /// A small tree then takes as long as a large one. A test uses it
    /// for a removal longer than a fixed wait, and for its stop.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn slow_removal(&self, delay: std::time::Duration) {
        let millis = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        self.removal_entry_delay_ms.store(millis, Ordering::Relaxed);
    }

    /// Wait `delay` after the end of every later removal walk.
    ///
    /// The answer then goes after the wait. A stop in that time comes
    /// after the last stop check of the walk.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn slow_removal_answer(&self, delay: std::time::Duration) {
        let millis = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        self.removal_answer_delay_ms
            .store(millis, Ordering::Relaxed);
    }

    /// The controls of one manage request.
    fn manage_controls(&self) -> manage::Controls {
        #[allow(unused_mut)]
        let mut controls = manage::Controls::default();
        #[cfg(any(test, feature = "test-hooks"))]
        {
            let millis = self.removal_entry_delay_ms.load(Ordering::Relaxed);
            controls.entry_delay = std::time::Duration::from_millis(millis);
            let millis = self.removal_answer_delay_ms.load(Ordering::Relaxed);
            controls.answer_delay = std::time::Duration::from_millis(millis);
        }
        controls
    }

    /// The Controller of the last request, as the provider saw it.
    ///
    /// The stream task sets the value before the request runs. A test
    /// reads it to see that a forged value never reaches the provider.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn last_controller(&self) -> Option<files_msg::ControllerInfo> {
        self.last_controller
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Serve one admitted stream in a task of its own.
    ///
    /// The call must run inside a Tokio runtime. The task ends when the
    /// answer is sent, or when the stream closes.
    pub fn serve<S: FilesStream>(self: &Arc<Self>, stream: S) {
        let service = Arc::clone(self);
        tokio::spawn(async move { service.run(stream).await });
    }

    /// Read the one request of a stream and answer it.
    ///
    /// A valid request kind that this build does not serve breaks the
    /// protocol, as a malformed body does. The Session closes with all
    /// its streams. No answer names the kind. Every Point updates
    /// together before the release, so a Controller never sends a kind
    /// that the Target lacks. That is a stated limit of the protocol.
    async fn run<S: FilesStream>(self: Arc<Self>, mut stream: S) {
        let Some(body) = stream.recv().await else {
            return;
        };
        let mut request = match files_msg::decode(&body) {
            Ok(request) if request.is_request() => request,
            // A body that does not decode, and an answer in the place of
            // the request, break the protocol.
            _ => {
                stream.report_violation().await;
                return;
            }
        };
        // The authenticated peer names the Controller. A value that the
        // Controller sent never reaches the provider.
        request.set_controller(stream.controller());
        #[cfg(any(test, feature = "test-hooks"))]
        {
            *self
                .last_controller
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = request.controller().cloned();
        }
        let peer = request
            .controller()
            .map_or("", |controller| controller.short_id.as_str());
        lptr_log::emit!(
            lptr_log::catalog::FILES_REQUEST,
            request = request.kind(),
            peer = lptr_log::ShortId::new(peer)
        );
        let Some(home) = self.home() else {
            let _ = send_error(
                &mut stream,
                &FileError::new(lptr_ipc::ERR_NOT_FOUND, &PathBuf::new()),
            )
            .await;
            stream.close().await;
            return;
        };
        match request {
            FilesMsg::DirList { path, .. } => {
                let path = fs::resolve(&home, &path);
                self.answer_list(&mut stream, path).await;
            }
            FilesMsg::Stat { path, .. } => {
                let path = fs::resolve(&home, &path);
                answer_stat(&mut stream, path).await;
            }
            FilesMsg::Read { path, .. } => {
                let path = fs::resolve(&home, &path);
                let hooks = Arc::clone(&self.read_hooks);
                if transfer::answer_read(&mut stream, path, hooks).await
                    == transfer::ReadEnd::Cancelled
                {
                    self.reads_cancelled.fetch_add(1, Ordering::Relaxed);
                }
            }
            FilesMsg::TreeRead { path, .. } => {
                let path = fs::resolve(&home, &path);
                let hooks = Arc::clone(&self.read_hooks);
                if transfer::answer_tree_read(&mut stream, path, hooks).await
                    == transfer::ReadEnd::Cancelled
                {
                    self.reads_cancelled.fetch_add(1, Ordering::Relaxed);
                }
            }
            FilesMsg::TreeWrite {
                path,
                name,
                overwrite,
                ..
            } => {
                let request = transfer::TreeWriteRequest {
                    path: fs::resolve(&home, &path),
                    name: name.0,
                    overwrite,
                };
                let hooks = Arc::clone(&self.write_hooks);
                if transfer::answer_tree_write(&mut stream, request, hooks).await
                    == transfer::WriteEnd::Cancelled
                {
                    self.writes_cancelled.fetch_add(1, Ordering::Relaxed);
                }
            }
            FilesMsg::Write {
                path,
                name,
                overwrite,
                mode,
                mtime,
                ..
            } => {
                let request = transfer::WriteRequest {
                    path: fs::resolve(&home, &path),
                    name: name.0,
                    overwrite,
                    mode,
                    mtime,
                };
                let hooks = Arc::clone(&self.write_hooks);
                if transfer::answer_write(&mut stream, request, hooks).await
                    == transfer::WriteEnd::Cancelled
                {
                    self.writes_cancelled.fetch_add(1, Ordering::Relaxed);
                }
            }
            FilesMsg::Mkdir { path, .. } => {
                let request = manage::ManageRequest::Mkdir(fs::resolve(&home, &path));
                answer_manage(&mut stream, request, self.manage_controls()).await;
            }
            FilesMsg::Touch { path, .. } => {
                let request = manage::ManageRequest::Touch(fs::resolve(&home, &path));
                answer_manage(&mut stream, request, self.manage_controls()).await;
            }
            FilesMsg::Rename {
                from,
                to,
                overwrite,
                dry_run,
                ..
            } => {
                // A rename refuses an empty path on either side, as a
                // remove does. `~` and `.` still name the home.
                if from.is_empty() || to.is_empty() {
                    let error = FileError::new(lptr_ipc::ERR_NAME_INVALID, &PathBuf::new());
                    let _ = send_error(&mut stream, &error).await;
                    stream.close().await;
                    return;
                }
                let request = manage::ManageRequest::Rename {
                    from: fs::resolve(&home, &from),
                    to: fs::resolve(&home, &to),
                    overwrite,
                    dry_run,
                };
                answer_manage(&mut stream, request, self.manage_controls()).await;
            }
            FilesMsg::Remove {
                path,
                recursive,
                dry_run,
                ..
            } => {
                // An empty path names the home for the other requests
                // but a rename. A remove refuses it, so an unset variable
                // of a shell never removes the home. `~` and `.` still
                // name it.
                if path.is_empty() {
                    let error = FileError::new(lptr_ipc::ERR_NAME_INVALID, &PathBuf::new());
                    let _ = send_error(&mut stream, &error).await;
                    stream.close().await;
                    return;
                }
                let request = manage::ManageRequest::Remove {
                    path: fs::resolve(&home, &path),
                    recursive,
                    dry_run,
                };
                let controls = self.manage_controls();
                if dry_run {
                    answer_manage(&mut stream, request, controls).await;
                } else {
                    answer_removal(&mut stream, request, controls).await;
                }
            }
            _ => {
                stream.report_violation().await;
                return;
            }
        }
        stream.close().await;
    }

    /// Answer a listing request with its parts.
    ///
    /// A blocking task reads the folder and fills the parts. The parts
    /// pass one bounded queue, so the reader stops while the stream holds
    /// no credit.
    async fn answer_list<S: FilesStream>(&self, stream: &mut S, path: PathBuf) {
        let (parts_tx, mut parts_rx) = tokio::sync::mpsc::channel(PAGE_QUEUE);
        let reader = tokio::task::spawn_blocking(move || list_parts(&path, &parts_tx));
        let mut sent = 0u64;
        while let Some(part) = parts_rx.recv().await {
            if stream.send(part).await.is_err() {
                // The receiver drops, so the reader stops at its next part.
                return;
            }
            if sent > 0 {
                self.more_parts.fetch_add(1, Ordering::Relaxed);
            }
            sent += 1;
        }
        match reader.await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                let _ = send_error(stream, &error).await;
            }
            Err(_) => {
                let error = FileError::new(lptr_ipc::ERR_IO_ERROR, &PathBuf::new());
                let _ = send_error(stream, &error).await;
            }
        }
    }
}

/// Answer one manage request: its result, its plan, or its error.
async fn answer_manage<S: FilesStream>(
    stream: &mut S,
    request: manage::ManageRequest,
    controls: manage::Controls,
) {
    let answer = tokio::task::spawn_blocking(move || manage::run(&request, &controls)).await;
    let message = match answer {
        Ok(Ok(message)) => message,
        Ok(Err(error)) => error_msg(&error),
        Err(_) => error_msg(&FileError::new(lptr_ipc::ERR_IO_ERROR, &PathBuf::new())),
    };
    if let Ok(body) = files_msg::encode(&message) {
        let _ = stream.send(body).await;
    }
}

/// Answer a removal that is no dry run.
///
/// `removing` goes out first, so the Controller waits with no fixed
/// limit. The removal then runs on the blocking pool while this task
/// reads the stream. `stop` and the close of the stream set the stop of
/// the walk. The walk then stops before its next entry. Every other
/// message breaks the protocol and stops the walk too. The answer is
/// `removed`, with `stopped` for a stop, or the error.
async fn answer_removal<S: FilesStream>(
    stream: &mut S,
    request: manage::ManageRequest,
    mut controls: manage::Controls,
) {
    let Ok(body) = files_msg::encode(&FilesMsg::Removing {}) else {
        return;
    };
    if stream.send(body).await.is_err() {
        return;
    }
    let stop = Arc::clone(&controls.stop);
    // One `skipped` message waits at most, so the walk keeps the pace of
    // the stream.
    let (skips, mut skipped) = tokio::sync::mpsc::channel(1);
    controls.skips = Some(skips);
    let mut work = tokio::task::spawn_blocking(move || {
        let answer = manage::run(&request, &controls);
        if !controls.answer_delay.is_zero() {
            std::thread::sleep(controls.answer_delay);
        }
        answer
    });
    let mut reading = true;
    let answer = loop {
        tokio::select! {
            answer = &mut work => break answer,
            Some(message) = skipped.recv() => {
                // A report that does not encode is lost alone. Only a
                // failed send means that the stream is gone.
                let gone = match files_msg::encode(&message) {
                    Ok(body) => stream.send(body).await.is_err(),
                    Err(_) => false,
                };
                if gone {
                    // The stream is gone: the walk stops before its next
                    // entry, as for a close.
                    stop.store(true, Ordering::Release);
                    skipped.close();
                }
            }
            body = stream.recv(), if reading => {
                // One message at most: a stop, a close, or a violation.
                reading = false;
                stop.store(true, Ordering::Release);
                let asked = body
                    .as_deref()
                    .map(files_msg::decode)
                    .is_none_or(|message| matches!(message, Ok(FilesMsg::Stop {})));
                if !asked {
                    stream.report_violation().await;
                }
            }
        }
    };
    // The last report can wait in the queue after the end of the walk.
    while let Ok(message) = skipped.try_recv() {
        if let Ok(body) = files_msg::encode(&message)
            && stream.send(body).await.is_err()
        {
            return;
        }
    }
    let message = match answer {
        Ok(Ok(message)) => message,
        Ok(Err(error)) => error_msg(&error),
        Err(_) => error_msg(&FileError::new(lptr_ipc::ERR_IO_ERROR, &PathBuf::new())),
    };
    if let Ok(body) = files_msg::encode(&message) {
        let _ = stream.send(body).await;
    }
}

/// Answer a stat request.
async fn answer_stat<S: FilesStream>(stream: &mut S, path: PathBuf) {
    let answer = tokio::task::spawn_blocking(move || fs::stat(&path)).await;
    let message = match answer {
        Ok(Ok(answer)) => FilesMsg::StatInfo {
            path: WireBytes(answer.path.into_os_string().into_encoded_bytes()),
            kind: answer.entry.kind,
            size: answer.entry.size,
            mtime: answer.entry.mtime,
            mode: answer.entry.mode,
            hidden: answer.entry.hidden,
            target: answer.entry.target,
            children: answer.children,
        },
        Ok(Err(error)) => error_msg(&error),
        Err(_) => error_msg(&FileError::new(lptr_ipc::ERR_IO_ERROR, &PathBuf::new())),
    };
    if let Ok(body) = files_msg::encode(&message) {
        let _ = stream.send(body).await;
    }
}

/// Send the error message of one failed request.
pub(crate) async fn send_error<S: FilesStream>(
    stream: &mut S,
    error: &FileError,
) -> Result<(), StreamGone> {
    let body = files_msg::encode(&error_msg(error)).map_err(|_| StreamGone)?;
    stream.send(body).await
}

/// Build the error message of one failed request.
///
/// A path over the bound of the protocol leaves the message without a
/// path.
fn error_msg(error: &FileError) -> FilesMsg {
    let path = error.path.as_os_str().as_encoded_bytes().to_vec();
    FilesMsg::Error {
        code: error.code.to_string(),
        path: (!path.is_empty() && path.len() <= files_msg::MAX_PATH_BYTES)
            .then_some(WireBytes(path)),
        errno: error.errno,
    }
}

/// Read one folder and send its listing in parts.
///
/// Each part fills one body. The first part is a `dir_entries`, every
/// later part a `dir_entries_more`. Every part but the last says that
/// more follow. A closed queue stops the read.
fn list_parts(
    path: &std::path::Path,
    parts: &tokio::sync::mpsc::Sender<Vec<u8>>,
) -> Result<(), FileError> {
    let folder = WireBytes(path.as_os_str().as_encoded_bytes().to_vec());
    let encode_failed = |_: FilesMsgError| FileError::new(lptr_ipc::ERR_NAME_INVALID, path);
    let head = files_msg::encode(&FilesMsg::DirEntries {
        path: folder.clone(),
        entries: Vec::new(),
        more: true,
    })
    .map_err(encode_failed)?;
    // The head of the first part is the largest head of any part.
    let budget = MAX_BODY_BYTES.saturating_sub(head.len() + LIST_HEAD_RESERVE);
    let mut part = PartBuilder {
        folder,
        entries: Vec::new(),
        used: 0,
        first: true,
    };
    let mut closed = false;
    let mut failed = None;
    fs::list_dir(path, |entry| {
        // An entry that passes a bound of the protocol stays out.
        let Ok(len) = files_msg::entry_len(&entry) else {
            return true;
        };
        if !part.entries.is_empty() && part.used + len > budget {
            match part.take(true) {
                Ok(body) => {
                    if parts.blocking_send(body).is_err() {
                        closed = true;
                        return false;
                    }
                }
                Err(error) => {
                    failed = Some(error);
                    return false;
                }
            }
        }
        part.used += len;
        part.entries.push(entry);
        true
    })?;
    if let Some(error) = failed {
        return Err(encode_failed(error));
    }
    if closed {
        return Ok(());
    }
    let body = part.take(false).map_err(encode_failed)?;
    // A closed queue needs no answer: the stream is gone.
    let _ = parts.blocking_send(body);
    Ok(())
}

/// The part of a listing that the reader fills.
struct PartBuilder {
    /// The absolute path of the folder.
    folder: WireBytes,
    /// The entries of the part.
    entries: Vec<Entry>,
    /// The encoded bytes of the entries.
    used: usize,
    /// Whether the part is the first of the listing.
    first: bool,
}

impl PartBuilder {
    /// Encode the part and start the next one.
    fn take(&mut self, more: bool) -> Result<Vec<u8>, FilesMsgError> {
        let entries = std::mem::take(&mut self.entries);
        let message = if self.first {
            FilesMsg::DirEntries {
                path: self.folder.clone(),
                entries,
                more,
            }
        } else {
            FilesMsg::DirEntriesMore { entries, more }
        };
        self.first = false;
        self.used = 0;
        files_msg::encode(&message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files_msg::EntryKind;

    /// A stream of the tests: the request goes in, the answers come out.
    struct TestStream {
        /// The bodies that the peer sends.
        inbound: Vec<Vec<u8>>,
        /// The bodies that the service sent.
        sent: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        /// The authenticated Controller of the stream.
        controller: Option<files_msg::ControllerInfo>,
        /// Whether the stream closes after the inbound bodies. Else it
        /// stays open and silent.
        closes: bool,
    }

    impl FilesStream for TestStream {
        fn controller(&self) -> Option<files_msg::ControllerInfo> {
            self.controller.clone()
        }

        async fn send(&mut self, body: Vec<u8>) -> Result<(), StreamGone> {
            self.sent.send(body).map_err(|_| StreamGone)
        }

        async fn recv(&mut self) -> Option<Vec<u8>> {
            if self.inbound.is_empty() {
                if self.closes {
                    return None;
                }
                // The peer of a test sends nothing more and keeps the
                // stream open.
                return std::future::pending().await;
            }
            Some(self.inbound.remove(0))
        }

        async fn close(&mut self) {}

        async fn report_violation(&mut self) {
            let _ = self.sent.send(b"violation".to_vec());
        }
    }

    /// Run one request against a service and collect the answers.
    async fn exchange(service: &Arc<FilesService>, request: &FilesMsg) -> Vec<FilesMsg> {
        let (sent, mut answers) = tokio::sync::mpsc::unbounded_channel();
        let body = files_msg::encode(request).expect("the request encodes");
        Arc::clone(service)
            .run(TestStream {
                inbound: vec![body],
                sent,
                controller: None,
                closes: false,
            })
            .await;
        let mut messages = Vec::new();
        while let Ok(body) = answers.try_recv() {
            messages.push(files_msg::decode(&body).expect("each answer decodes"));
        }
        messages
    }

    /// A folder of many long names arrives whole, in parts that each
    /// fit one body.
    ///
    /// Falsification: send every part with `more: false`. The reader of
    /// the parts then stops after the first part, and the count goes RED.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_long_listing_splits_into_parts() {
        let dir = tempfile::TempDir::new().expect("a temporary folder");
        let count = 2_000;
        for index in 0..count {
            let name = format!("{index:05}{}", "n".repeat(95));
            std::fs::write(dir.path().join(name), b"").expect("write");
        }
        let service = Arc::new(FilesService::new());
        service.set_home(dir.path().to_path_buf());
        let answers = exchange(
            &service,
            &FilesMsg::DirList {
                controller: None,
                path: String::new(),
                all: false,
            },
        )
        .await;
        assert!(answers.len() > 1, "the listing must split");
        let mut names = std::collections::BTreeSet::new();
        let mut last_more = true;
        for (index, answer) in answers.iter().enumerate() {
            let (entries, more) = match (index, answer) {
                (0, FilesMsg::DirEntries { entries, more, .. }) => (entries, *more),
                (_, FilesMsg::DirEntriesMore { entries, more }) if index > 0 => (entries, *more),
                other => panic!("an answer out of order: {other:?}"),
            };
            assert_eq!(
                more,
                index + 1 < answers.len(),
                "more marks every part but the last"
            );
            last_more = more;
            for entry in entries {
                assert_eq!(entry.kind, EntryKind::File);
                assert!(names.insert(entry.name.0.clone()), "no duplicate");
            }
        }
        assert!(!last_more);
        assert_eq!(names.len(), count);
        assert_eq!(service.more_parts_sent(), (answers.len() - 1) as u64);
    }

    /// A read sends the head, then the chunks in order, then the end. The
    /// end holds the size and the SHA-256 of every byte. A folder, a
    /// missing path, and an empty file each get their answer.
    ///
    /// Falsification: hash each chunk before its last byte in
    /// `read_file`. The hash of the end then differs, and the test goes
    /// RED.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_read_sends_the_chunks_and_the_hash() {
        use sha2::Digest;
        let dir = tempfile::TempDir::new().expect("a temporary folder");
        let content: Vec<u8> = (0..200_000u32).map(|index| (index % 251) as u8).collect();
        std::fs::write(dir.path().join("a.bin"), &content).expect("write");
        std::fs::write(dir.path().join("empty"), b"").expect("write");
        std::fs::create_dir(dir.path().join("docs")).expect("mkdir");
        let service = Arc::new(FilesService::new());
        service.set_home(dir.path().to_path_buf());

        let read = |path: &str| FilesMsg::Read {
            controller: None,
            path: path.to_string(),
        };
        let answers = exchange(&service, &read("a.bin")).await;
        let mut received = Vec::new();
        match answers.as_slice() {
            [
                FilesMsg::ReadBegin { size, .. },
                chunks @ ..,
                FilesMsg::ReadEnd { size: end, sha256 },
            ] => {
                assert_eq!(*size, 200_000);
                for chunk in chunks {
                    let FilesMsg::Chunk { data } = chunk else {
                        panic!("a chunk between the head and the end: {chunk:?}");
                    };
                    assert!(data.len() <= files_msg::MAX_CHUNK_BYTES);
                    received.extend_from_slice(data);
                }
                assert_eq!(chunks.len(), 4, "200 000 bytes take four chunks");
                assert_eq!(*end, 200_000);
                assert_eq!(sha256.as_slice(), sha2::Sha256::digest(&content).as_slice());
            }
            other => panic!("head, chunks, and end: {other:?}"),
        }
        assert_eq!(received, content);

        let empty = exchange(&service, &read("empty")).await;
        match empty.as_slice() {
            [
                FilesMsg::ReadBegin { size: 0, .. },
                FilesMsg::ReadEnd { size: 0, sha256 },
            ] => assert_eq!(sha256.as_slice(), sha2::Sha256::digest(b"").as_slice()),
            other => panic!("an empty read: {other:?}"),
        }
        for (path, code) in [
            ("docs", lptr_ipc::ERR_NOT_A_FILE),
            ("nothing", lptr_ipc::ERR_NOT_FOUND),
        ] {
            match exchange(&service, &read(path)).await.as_slice() {
                [FilesMsg::Error { code: got, .. }] => assert_eq!(got, code, "{path}"),
                other => panic!("one error for {path}: {other:?}"),
            }
        }
    }

    /// A stat names the absolute path and the child count. A missing
    /// path gives `not_found` with the path. An answer in the place of
    /// the request breaks the protocol.
    ///
    /// Falsification: resolve the path against the root and not the
    /// home. The absolute path then differs, and the test goes RED.
    #[tokio::test(flavor = "multi_thread")]
    async fn stat_answers_and_errors() {
        let dir = tempfile::TempDir::new().expect("a temporary folder");
        std::fs::create_dir(dir.path().join("docs")).expect("mkdir");
        std::fs::write(dir.path().join("docs").join("a.txt"), b"abc").expect("write");
        let service = Arc::new(FilesService::new());
        service.set_home(dir.path().to_path_buf());

        let answers = exchange(
            &service,
            &FilesMsg::Stat {
                controller: None,
                path: "docs".into(),
            },
        )
        .await;
        let expected = dir.path().join("docs");
        match answers.as_slice() {
            [
                FilesMsg::StatInfo {
                    path,
                    kind,
                    children,
                    ..
                },
            ] => {
                assert_eq!(path.as_bytes(), expected.as_os_str().as_encoded_bytes());
                assert_eq!(*kind, EntryKind::Folder);
                assert_eq!(*children, Some(1));
            }
            other => panic!("one stat answer: {other:?}"),
        }

        let answers = exchange(
            &service,
            &FilesMsg::Stat {
                controller: None,
                path: "~/nothing".into(),
            },
        )
        .await;
        match answers.as_slice() {
            [FilesMsg::Error { code, path, .. }] => {
                assert_eq!(code, lptr_ipc::ERR_NOT_FOUND);
                let missing = dir.path().join("nothing");
                assert_eq!(
                    path.as_ref().map(WireBytes::as_bytes),
                    Some(missing.as_os_str().as_encoded_bytes())
                );
            }
            other => panic!("one error answer: {other:?}"),
        }

        let (sent, mut answers) = tokio::sync::mpsc::unbounded_channel();
        let body = files_msg::encode(&FilesMsg::DirEntriesMore {
            entries: Vec::new(),
            more: false,
        })
        .expect("encodes");
        Arc::clone(&service)
            .run(TestStream {
                inbound: vec![body],
                sent,
                controller: None,
                closes: false,
            })
            .await;
        assert_eq!(answers.try_recv().ok(), Some(b"violation".to_vec()));
    }

    /// The one answer of a manage request.
    async fn manage(service: &Arc<FilesService>, request: FilesMsg) -> FilesMsg {
        let mut answers = exchange(service, &request).await;
        assert_eq!(answers.len(), 1, "one answer: {answers:?}");
        answers.remove(0)
    }

    /// The last answer of a removal that is no dry run.
    ///
    /// The Target answers `removing` at once, then the end.
    async fn removal(service: &Arc<FilesService>, request: FilesMsg) -> FilesMsg {
        let mut answers = exchange(service, &request).await;
        assert_eq!(answers.len(), 2, "two answers: {answers:?}");
        assert_eq!(answers[0], FilesMsg::Removing {}, "removing comes first");
        answers.remove(1)
    }

    /// The code of an error answer.
    fn code_of(answer: &FilesMsg) -> &str {
        match answer {
            FilesMsg::Error { code, .. } => code,
            other => panic!("an error answer: {other:?}"),
        }
    }

    /// The wire form of a path.
    fn wire(path: &std::path::Path) -> WireBytes {
        WireBytes(path.as_os_str().as_encoded_bytes().to_vec())
    }

    /// A service whose home is a new temporary folder.
    fn managed() -> (tempfile::TempDir, Arc<FilesService>) {
        let dir = tempfile::TempDir::new().expect("a temporary folder");
        let service = Arc::new(FilesService::new());
        service.set_home(dir.path().to_path_buf());
        (dir, service)
    }

    /// `mkdir` makes a folder and refuses an existing name. `touch`
    /// creates an empty file and moves the time of an existing file
    /// forward. A folder takes no `touch`.
    ///
    /// Falsification: make the folder with `create_dir_all`. The second
    /// `mkdir` then passes, and the test goes RED. Drop the time of
    /// `touch`: the time stays, and the test goes RED.
    #[tokio::test(flavor = "multi_thread")]
    async fn mkdir_and_touch() {
        let (dir, service) = managed();
        let mkdir = || FilesMsg::Mkdir {
            controller: None,
            path: "d".into(),
        };
        let done = FilesMsg::Done {
            path: Some(wire(&dir.path().join("d"))),
            from: None,
            to: None,
        };
        assert_eq!(manage(&service, mkdir()).await, done);
        assert!(dir.path().join("d").is_dir());
        assert_eq!(
            code_of(&manage(&service, mkdir()).await),
            lptr_ipc::ERR_EXISTS
        );

        let touch = || FilesMsg::Touch {
            controller: None,
            path: "f".into(),
        };
        let file = dir.path().join("f");
        assert!(matches!(
            manage(&service, touch()).await,
            FilesMsg::Done { path: Some(_), .. }
        ));
        assert_eq!(std::fs::metadata(&file).expect("the file exists").len(), 0);
        let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
        std::fs::File::options()
            .write(true)
            .open(&file)
            .expect("open")
            .set_modified(old)
            .expect("the old time applies");
        assert!(matches!(
            manage(&service, touch()).await,
            FilesMsg::Done { .. }
        ));
        let modified = std::fs::metadata(&file)
            .expect("stat")
            .modified()
            .expect("a time");
        assert!(modified > old + std::time::Duration::from_secs(86_400));
        let folder = manage(
            &service,
            FilesMsg::Touch {
                controller: None,
                path: "d".into(),
            },
        )
        .await;
        assert_eq!(code_of(&folder), lptr_ipc::ERR_NOT_A_FILE);
    }

    /// `rename` moves a path and refuses an existing name without
    /// `overwrite`. With it the name is replaced. A dry run plans the one
    /// path and changes nothing.
    ///
    /// Falsification: rename with a plain rename and no check. The
    /// existing name is then replaced, and the test goes RED. Ignore
    /// `dry_run`: the path moves, and the test goes RED.
    #[tokio::test(flavor = "multi_thread")]
    async fn rename_conflict_and_dry_run() {
        let (dir, service) = managed();
        let home = dir.path();
        std::fs::write(home.join("a"), b"A").expect("write");
        std::fs::write(home.join("b"), b"B").expect("write");
        let rename = |from: &str, to: &str, overwrite, dry_run| FilesMsg::Rename {
            controller: None,
            from: from.into(),
            to: to.into(),
            overwrite,
            dry_run,
        };
        assert_eq!(
            manage(&service, rename("a", "c", false, false)).await,
            FilesMsg::Done {
                path: None,
                from: Some(wire(&home.join("a"))),
                to: Some(wire(&home.join("c"))),
            }
        );
        assert!(!home.join("a").exists());
        let refused = manage(&service, rename("c", "b", false, false)).await;
        assert_eq!(code_of(&refused), lptr_ipc::ERR_EXISTS);
        assert_eq!(std::fs::read(home.join("b")).expect("read"), b"B");
        assert_eq!(std::fs::read(home.join("c")).expect("read"), b"A");

        let plan = manage(&service, rename("c", "x", false, true)).await;
        assert_eq!(
            plan,
            FilesMsg::Plan {
                entries: vec![wire(&home.join("c"))],
                more: 0,
            }
        );
        assert!(home.join("c").exists() && !home.join("x").exists());

        let replaced = manage(&service, rename("c", "b", true, false)).await;
        assert!(matches!(replaced, FilesMsg::Done { .. }), "{replaced:?}");
        assert_eq!(std::fs::read(home.join("b")).expect("read"), b"A");
        assert!(!home.join("c").exists());
        let missing = manage(&service, rename("nothing", "y", false, false)).await;
        assert_eq!(code_of(&missing), lptr_ipc::ERR_NOT_FOUND);
    }

    /// `remove` deletes a file and refuses a folder with content without
    /// `recursive`. With it the folder goes with its content. A dry run
    /// lists every path that would go and changes nothing. The root
    /// folder `/` takes no `remove`.
    ///
    /// Falsification: drop the content check of a folder. The folder
    /// then goes without `recursive`, and the test goes RED. Ignore
    /// `dry_run`: the folder goes, and the test goes RED.
    #[tokio::test(flavor = "multi_thread")]
    async fn remove_and_dry_run() {
        let (dir, service) = managed();
        let home = dir.path();
        std::fs::write(home.join("f"), b"F").expect("write");
        let tree = home.join("tree");
        std::fs::create_dir_all(tree.join("a/b")).expect("mkdir");
        for index in 0..8 {
            std::fs::write(tree.join(format!("a/b/f{index}")), b"x").expect("write");
        }
        std::os::unix::fs::symlink("/etc", tree.join("link")).expect("link");
        let remove = |path: &str, recursive, dry_run| FilesMsg::Remove {
            controller: None,
            path: path.into(),
            recursive,
            dry_run,
        };
        assert_eq!(
            removal(&service, remove("f", false, false)).await,
            FilesMsg::Removed {
                path: wire(&home.join("f")),
                count: 1,
                stopped: false,
            }
        );
        assert!(!home.join("f").exists());
        let refused = removal(&service, remove("tree", false, false)).await;
        assert_eq!(code_of(&refused), lptr_ipc::ERR_NOT_EMPTY);
        assert!(tree.exists());

        let plan = manage(&service, remove("tree", true, true)).await;
        let FilesMsg::Plan { entries, more } = plan else {
            panic!("a plan: {plan:?}");
        };
        assert_eq!((entries.len(), more), (12, 0), "the folder and 11 paths");
        assert!(entries.contains(&wire(&tree)));
        assert!(tree.join("a/b/f7").exists(), "a dry run changes nothing");

        assert_eq!(
            removal(&service, remove("tree", true, false)).await,
            FilesMsg::Removed {
                path: wire(&tree),
                count: 12,
                stopped: false,
            }
        );
        assert!(!tree.exists());
        assert!(
            std::path::Path::new("/etc").exists(),
            "a link is not followed"
        );
        let missing = removal(&service, remove("nothing", false, false)).await;
        assert_eq!(code_of(&missing), lptr_ipc::ERR_NOT_FOUND);
        let root = manage(&service, remove("/", true, true)).await;
        assert_eq!(code_of(&root), lptr_ipc::ERR_NAME_INVALID);
    }

    /// A remove without `recursive` refuses a folder with a child, and
    /// the child stays. An empty folder goes with a count of one.
    ///
    /// Falsification: remove the folder with `remove_dir_all` without
    /// `recursive`. The child then goes, and the test goes RED.
    #[tokio::test(flavor = "multi_thread")]
    async fn remove_without_recursive_keeps_a_child() {
        let (dir, service) = managed();
        let home = dir.path();
        let full = home.join("full");
        std::fs::create_dir(&full).expect("mkdir");
        std::fs::write(full.join("keep.txt"), b"KEEP").expect("write");
        std::fs::create_dir(home.join("empty")).expect("mkdir");
        let remove = |path: &str, dry_run| FilesMsg::Remove {
            controller: None,
            path: path.into(),
            recursive: false,
            dry_run,
        };

        let refused = removal(&service, remove("full", false)).await;
        assert_eq!(code_of(&refused), lptr_ipc::ERR_NOT_EMPTY);
        let FilesMsg::Error { path, .. } = &refused else {
            panic!("an error answer: {refused:?}");
        };
        assert_eq!(
            path.as_ref(),
            Some(&wire(&full)),
            "the error names the folder"
        );
        assert_eq!(
            std::fs::read(full.join("keep.txt")).expect("the child stays"),
            b"KEEP"
        );
        let planned = manage(&service, remove("full", true)).await;
        assert_eq!(code_of(&planned), lptr_ipc::ERR_NOT_EMPTY);

        assert_eq!(
            removal(&service, remove("empty", false)).await,
            FilesMsg::Removed {
                path: wire(&home.join("empty")),
                count: 1,
                stopped: false,
            }
        );
        assert!(!home.join("empty").exists());
    }

    /// A hostile Controller sends a `remove` with an empty path. The
    /// Target refuses it with `name_invalid` and removes nothing. `~`
    /// and `.` still name the home, and a stat of the empty path too.
    ///
    /// Falsification: drop the empty check of the stream task. The
    /// empty path then resolves to the home, the home goes, and the
    /// test goes RED.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_empty_remove_path_is_refused() {
        let (dir, service) = managed();
        let home = dir.path().to_path_buf();
        std::fs::write(home.join("a.txt"), b"A").expect("write");
        let remove = |path: &str, dry_run| FilesMsg::Remove {
            controller: None,
            path: path.into(),
            recursive: true,
            dry_run,
        };

        for dry_run in [false, true] {
            let refused = manage(&service, remove("", dry_run)).await;
            assert_eq!(code_of(&refused), lptr_ipc::ERR_NAME_INVALID, "{dry_run}");
        }
        assert!(home.join("a.txt").exists(), "the home keeps its content");

        for named in ["~", "."] {
            let plan = manage(&service, remove(named, true)).await;
            let FilesMsg::Plan { entries, .. } = plan else {
                panic!("a plan for {named}: {plan:?}");
            };
            assert!(entries.contains(&wire(&home)), "{named} names the home");
            assert!(entries.contains(&wire(&home.join("a.txt"))));
        }
        match manage(
            &service,
            FilesMsg::Stat {
                controller: None,
                path: "".into(),
            },
        )
        .await
        {
            FilesMsg::StatInfo { path, .. } => assert_eq!(path, wire(&home)),
            other => panic!("a stat of the home: {other:?}"),
        }
        assert!(home.join("a.txt").exists(), "a dry run changes nothing");
    }

    /// `touch` keeps a link as a link and gives `not_a_file`. A FIFO and
    /// a socket give `special_file`. The target of the link keeps its
    /// time.
    ///
    /// Falsification: drop the kind check of `touch`. The FIFO then
    /// gives `io_error`, and the test goes RED.
    #[tokio::test(flavor = "multi_thread")]
    async fn touch_keeps_links_and_refuses_special_files() {
        let (dir, service) = managed();
        let home = dir.path();
        std::fs::write(home.join("target"), b"T").expect("write");
        let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
        std::fs::File::options()
            .write(true)
            .open(home.join("target"))
            .expect("open")
            .set_modified(old)
            .expect("the old time applies");
        std::os::unix::fs::symlink("target", home.join("link")).expect("link");
        let made = std::process::Command::new("mkfifo")
            .arg(home.join("pipe"))
            .status()
            .expect("mkfifo runs");
        assert!(made.success());
        let _socket =
            std::os::unix::net::UnixListener::bind(home.join("sock")).expect("the socket binds");
        let touch = |path: &str| FilesMsg::Touch {
            controller: None,
            path: path.into(),
        };
        let link = manage(&service, touch("link")).await;
        assert_eq!(code_of(&link), lptr_ipc::ERR_NOT_A_FILE);
        assert_eq!(
            std::fs::read_link(home.join("link")).expect("still a link"),
            std::path::Path::new("target")
        );
        let modified = std::fs::metadata(home.join("target"))
            .expect("stat")
            .modified()
            .expect("a time");
        assert_eq!(modified, old, "the target keeps its time");
        for special in ["pipe", "sock"] {
            let answer = manage(&service, touch(special)).await;
            assert_eq!(code_of(&answer), lptr_ipc::ERR_SPECIAL_FILE, "{special}");
        }
    }

    /// A move of a folder into its own child gives `name_invalid`. The
    /// dry run and the move give it, with and without `overwrite`. The
    /// tree stays.
    ///
    /// Falsification: drop the check of `rename`. The dry run then plans
    /// the move, and the test goes RED.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_folder_never_moves_into_itself() {
        let (dir, service) = managed();
        std::fs::create_dir_all(dir.path().join("d/inner")).expect("mkdir");
        for overwrite in [false, true] {
            for dry_run in [true, false] {
                let answer = manage(
                    &service,
                    FilesMsg::Rename {
                        controller: None,
                        from: "d".into(),
                        to: "d/inner/sub".into(),
                        overwrite,
                        dry_run,
                    },
                )
                .await;
                assert_eq!(
                    code_of(&answer),
                    lptr_ipc::ERR_NAME_INVALID,
                    "{overwrite} {dry_run}"
                );
            }
        }
        assert!(dir.path().join("d/inner").is_dir(), "the tree stays");
    }

    /// A hostile Controller sends a `rename` with an empty path on one
    /// side. The Target refuses it with `name_invalid` and moves
    /// nothing, with and without `dry_run`. `~` still names the home.
    ///
    /// Falsification: drop the empty check of a rename in the stream
    /// task. The empty source then names the home, the home moves, and
    /// the test goes RED.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_empty_rename_path_is_refused() {
        let (dir, service) = managed();
        let home = dir.path().to_path_buf();
        std::fs::write(home.join("a.txt"), b"A").expect("write");
        let outside = tempfile::TempDir::new().expect("a temporary folder");
        let away = outside.path().join("moved");
        let away = away.to_str().expect("a text path").to_string();
        let rename = |from: &str, to: &str, dry_run| FilesMsg::Rename {
            controller: None,
            from: from.into(),
            to: to.into(),
            overwrite: false,
            dry_run,
        };
        for dry_run in [false, true] {
            for (from, to) in [("", away.as_str()), ("a.txt", "")] {
                let refused = manage(&service, rename(from, to, dry_run)).await;
                assert_eq!(
                    code_of(&refused),
                    lptr_ipc::ERR_NAME_INVALID,
                    "{from:?} {to:?} {dry_run}"
                );
            }
        }
        assert!(home.join("a.txt").exists(), "the home keeps its content");
        assert!(!outside.path().join("moved").exists(), "nothing moved");
        let plan = manage(&service, rename("~", &away, true)).await;
        assert_eq!(
            plan,
            FilesMsg::Plan {
                entries: vec![wire(&home)],
                more: 0,
            },
            "~ names the home"
        );
    }

    /// A folder that the user cannot change gives `permission_denied`
    /// with the path, for each of the four requests.
    ///
    /// Falsification: map `EACCES` to `io_error`. Each answer then names
    /// another code, and the test goes RED.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_read_only_folder_is_denied() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, service) = managed();
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).expect("mkdir");
        std::fs::write(locked.join("x"), b"x").expect("write");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o555)).expect("chmod");
        // The superuser passes every permission check.
        let denied = std::fs::write(locked.join("probe"), b"").is_err();
        let answers = [
            manage(
                &service,
                FilesMsg::Mkdir {
                    controller: None,
                    path: "locked/d".into(),
                },
            )
            .await,
            manage(
                &service,
                FilesMsg::Touch {
                    controller: None,
                    path: "locked/new".into(),
                },
            )
            .await,
            manage(
                &service,
                FilesMsg::Rename {
                    controller: None,
                    from: "locked/x".into(),
                    to: "locked/y".into(),
                    overwrite: false,
                    dry_run: false,
                },
            )
            .await,
            removal(
                &service,
                FilesMsg::Remove {
                    controller: None,
                    path: "locked/x".into(),
                    recursive: false,
                    dry_run: false,
                },
            )
            .await,
        ];
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        if !denied {
            return;
        }
        for answer in &answers {
            assert_eq!(
                code_of(answer),
                lptr_ipc::ERR_PERMISSION_DENIED,
                "{answer:?}"
            );
            let FilesMsg::Error {
                path: Some(path), ..
            } = answer
            else {
                panic!("the error names the path: {answer:?}");
            };
            assert!(
                path.as_bytes()
                    .starts_with(locked.as_os_str().as_encoded_bytes())
            );
        }
    }

    /// A hostile Controller names another Controller in its request.
    /// The provider sees the authenticated peer of the stream. A stream
    /// without that record gives the provider no Controller at all.
    ///
    /// Falsification: drop the `set_controller` call of the stream task.
    /// The provider then sees the forged value, and the test goes RED.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_forged_controller_never_reaches_the_provider() {
        let (dir, service) = managed();
        let real = files_msg::ControllerInfo {
            id: "real-id".to_string(),
            short_id: "real".to_string(),
            name: "real Controller".to_string(),
        };
        let forged = files_msg::ControllerInfo {
            id: "forged-id".to_string(),
            short_id: "forged".to_string(),
            name: "forged Controller".to_string(),
        };
        let request = FilesMsg::Stat {
            path: String::new(),
            controller: Some(forged.clone()),
        };
        for authenticated in [Some(real.clone()), None] {
            let (sent, mut answers) = tokio::sync::mpsc::unbounded_channel();
            let body = files_msg::encode(&request).expect("the request encodes");
            Arc::clone(&service)
                .run(TestStream {
                    inbound: vec![body],
                    sent,
                    controller: authenticated.clone(),
                    closes: false,
                })
                .await;
            let answer = answers.try_recv().expect("one answer");
            match files_msg::decode(&answer).expect("the answer decodes") {
                FilesMsg::StatInfo { path, .. } => assert_eq!(path, wire(dir.path())),
                other => panic!("a stat answer: {other:?}"),
            }
            assert_eq!(
                service.last_controller(),
                authenticated,
                "the provider sees the authenticated peer, never {forged:?}"
            );
        }
    }

    /// A tree of `files` files under `tree`, with one link to a folder
    /// outside the tree. The answer is the path of the outside file.
    fn tree_with_a_link(home: &std::path::Path, files: usize) -> std::path::PathBuf {
        let tree = home.join("tree");
        std::fs::create_dir_all(tree.join("sub")).expect("mkdir");
        for index in 0..files {
            std::fs::write(tree.join(format!("sub/f{index:03}")), b"x").expect("write");
        }
        let outside = home.join("outside");
        std::fs::create_dir(&outside).expect("mkdir");
        std::fs::write(outside.join("keep.txt"), b"KEEP").expect("write");
        std::os::unix::fs::symlink(&outside, tree.join("link")).expect("link");
        std::os::unix::fs::symlink(&outside, tree.join("sub/link")).expect("link");
        outside.join("keep.txt")
    }

    /// The number of entries below a folder, the folder not counted.
    fn entries_below(folder: &std::path::Path) -> u64 {
        let mut count = 0;
        let Ok(entries) = std::fs::read_dir(folder) else {
            return 0;
        };
        for entry in entries.flatten() {
            count += 1;
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                count += entries_below(&entry.path());
            }
        }
        count
    }

    /// A removal removes a link as a link and never enters it. The
    /// folder behind the link keeps its file. The count names every
    /// path of the tree, the two links too.
    ///
    /// Falsification: open each child folder without `O_NOFOLLOW` and
    /// treat a link to a folder as a folder. The walk then empties the
    /// outside folder, and the test goes RED.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_removal_keeps_the_folder_behind_a_link() {
        let (dir, service) = managed();
        let keep = tree_with_a_link(dir.path(), 5);
        let tree = dir.path().join("tree");
        let request = FilesMsg::Remove {
            controller: None,
            path: "tree".into(),
            recursive: true,
            dry_run: false,
        };
        assert_eq!(
            removal(&service, request).await,
            FilesMsg::Removed {
                path: wire(&tree),
                count: 9,
                stopped: false,
            },
            "the root, sub, five files, and two links"
        );
        assert!(!tree.exists());
        assert_eq!(std::fs::read(&keep).expect("the file stays"), b"KEEP");
    }

    /// A `stop` of the Controller stops the removal before its next
    /// entry. The answer counts the paths that went, and the rest of the
    /// tree stays. A closed stream stops the removal the same way. A
    /// message other than `stop` breaks the protocol and stops it too.
    ///
    /// Falsification: let the stream task ignore the stream during the
    /// removal. The tree then goes whole, and the test goes RED.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stop_or_a_close_ends_a_removal() {
        let request = FilesMsg::Remove {
            controller: None,
            path: "tree".into(),
            recursive: true,
            dry_run: false,
        };
        let stop = files_msg::encode(&FilesMsg::Stop {}).expect("encodes");
        let other = files_msg::encode(&FilesMsg::Mkdir {
            controller: None,
            path: "x".into(),
        })
        .expect("encodes");
        for (label, later, closes) in [
            ("stop", vec![stop], false),
            ("close", Vec::new(), true),
            ("violation", vec![other], false),
        ] {
            let (dir, service) = managed();
            let keep = tree_with_a_link(dir.path(), 200);
            let tree = dir.path().join("tree");
            let before = entries_below(&tree) + 1;
            service.slow_removal(std::time::Duration::from_millis(5));
            let (sent, mut answers) = tokio::sync::mpsc::unbounded_channel();
            let mut inbound = vec![files_msg::encode(&request).expect("encodes")];
            inbound.extend(later);
            Arc::clone(&service)
                .run(TestStream {
                    inbound,
                    sent,
                    controller: None,
                    closes,
                })
                .await;
            let mut bodies = Vec::new();
            while let Ok(body) = answers.try_recv() {
                bodies.push(body);
            }
            let violated = bodies.iter().any(|body| body == b"violation");
            assert_eq!(violated, label == "violation", "{label}");
            let messages: Vec<FilesMsg> = bodies
                .iter()
                .filter(|body| body.as_slice() != b"violation")
                .map(|body| files_msg::decode(body).expect("decodes"))
                .collect();
            let [
                FilesMsg::Removing {},
                FilesMsg::Removed {
                    count,
                    stopped: true,
                    ..
                },
            ] = messages.as_slice()
            else {
                panic!("{label}: removing, then a stopped end: {messages:?}");
            };
            let left = entries_below(&tree) + 1;
            assert!(left > 100, "{label}: the rest stays: {left} of {before}");
            assert_eq!(count + left, before, "{label}: the count names what went");
            assert_eq!(std::fs::read(&keep).expect("the file stays"), b"KEEP");
        }
    }

    /// A stream whose second read blocks the thread of the runtime for
    /// 400 ms. The walk then ends, and its last report waits in the
    /// queue, before the stream task polls again.
    struct BlockedRecv {
        /// The stream that answers the reads.
        inner: TestStream,
        /// The reads so far.
        calls: u32,
    }

    impl FilesStream for BlockedRecv {
        fn controller(&self) -> Option<files_msg::ControllerInfo> {
            self.inner.controller()
        }

        async fn send(&mut self, body: Vec<u8>) -> Result<(), StreamGone> {
            self.inner.send(body).await
        }

        async fn recv(&mut self) -> Option<Vec<u8>> {
            self.calls += 1;
            if self.calls == 2 {
                std::thread::sleep(std::time::Duration::from_millis(400));
            }
            self.inner.recv().await
        }

        async fn close(&mut self) {}

        async fn report_violation(&mut self) {}
    }

    /// The last `skipped` report of a removal reaches the Controller.
    /// The report still waits in the queue at the end of the walk.
    ///
    /// The runtime has one thread, and the second read of the stream
    /// blocks it. The walk on the blocking pool then skips the folder
    /// at level 129 and ends. The stream task next sees the end of the
    /// walk and the queued report at one time. The case runs 24 rounds.
    ///
    /// Falsification: drop the drain of the queue after the end of the
    /// walk. Most rounds then lose the report, and the test goes RED.
    #[tokio::test(flavor = "current_thread")]
    async fn the_last_skip_arrives_after_the_walk() {
        let request = FilesMsg::Remove {
            controller: None,
            path: "tree".into(),
            recursive: true,
            dry_run: false,
        };
        for round in 0..24 {
            let (dir, service) = managed();
            let mut chain = dir.path().join("tree");
            for _ in 0..128 {
                chain.push("c");
            }
            std::fs::create_dir_all(chain.join("deep")).expect("the chain must exist");
            let (sent, mut answers) = tokio::sync::mpsc::unbounded_channel();
            Arc::clone(&service)
                .run(BlockedRecv {
                    inner: TestStream {
                        inbound: vec![files_msg::encode(&request).expect("the request encodes")],
                        sent,
                        controller: None,
                        closes: false,
                    },
                    calls: 0,
                })
                .await;
            let mut messages = Vec::new();
            while let Ok(body) = answers.try_recv() {
                messages.push(files_msg::decode(&body).expect("each answer decodes"));
            }
            let [
                FilesMsg::Removing {},
                FilesMsg::Skipped { rel, reason },
                FilesMsg::Removed {
                    count: 0,
                    stopped: false,
                    ..
                },
            ] = messages.as_slice()
            else {
                panic!("round {round}: removing, skipped, removed: {messages:?}");
            };
            assert_eq!(reason, lptr_ipc::ERR_TOO_DEEP, "round {round}");
            let expected = format!("{}/deep", vec!["c"; 128].join("/"));
            assert_eq!(rel.0, expected.as_bytes(), "round {round}");
        }
    }

    /// The error message keeps a path up to the bound of the protocol.
    /// A longer path and an empty path leave the message without a path,
    /// so the message still encodes.
    ///
    /// Falsification: let `error_msg` keep every path that is not empty.
    /// The overlong path then stays, and the test goes RED.
    #[test]
    fn an_error_message_drops_an_overlong_path() {
        let message = |path: Vec<u8>| {
            let path = PathBuf::from(String::from_utf8(path).expect("an ASCII path"));
            error_msg(&FileError::new(lptr_ipc::ERR_PERMISSION_DENIED, &path))
        };
        let at_bound = vec![b'a'; files_msg::MAX_PATH_BYTES];
        let FilesMsg::Error { path, .. } = message(at_bound.clone()) else {
            panic!("an error message");
        };
        assert_eq!(path, Some(WireBytes(at_bound)), "a path at the bound stays");
        let over = vec![b'a'; files_msg::MAX_PATH_BYTES + 1];
        let dropped = message(over);
        let FilesMsg::Error { code, path, .. } = &dropped else {
            panic!("an error message");
        };
        assert_eq!(code, lptr_ipc::ERR_PERMISSION_DENIED);
        assert_eq!(*path, None, "an overlong path is left out");
        assert!(files_msg::encode(&dropped).is_ok(), "the message encodes");
        let FilesMsg::Error { path, .. } = message(Vec::new()) else {
            panic!("an error message");
        };
        assert_eq!(path, None, "an empty path is left out");
    }

    /// A stream with the credit rule of a Session.
    ///
    /// Each send takes one unit of credit. A send waits while the
    /// stream holds no credit.
    struct CreditStream {
        /// The request, until the stream task takes it.
        request: Option<Vec<u8>>,
        /// The credit of the stream. The test adds to it.
        credit: Arc<tokio::sync::Semaphore>,
        /// The number of sends that started.
        sends: Arc<AtomicU64>,
        /// The number of sends that ended.
        ended: Arc<AtomicU64>,
        /// The bodies that the service sent.
        sent: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    }

    impl FilesStream for CreditStream {
        async fn send(&mut self, body: Vec<u8>) -> Result<(), StreamGone> {
            self.sends.fetch_add(1, Ordering::SeqCst);
            let unit = self.credit.acquire().await.map_err(|_| StreamGone)?;
            unit.forget();
            self.ended.fetch_add(1, Ordering::SeqCst);
            self.sent.send(body).map_err(|_| StreamGone)
        }

        async fn recv(&mut self) -> Option<Vec<u8>> {
            match self.request.take() {
                Some(body) => Some(body),
                // The Controller sends nothing more and keeps the stream
                // open.
                None => std::future::pending().await,
            }
        }

        async fn close(&mut self) {}

        async fn report_violation(&mut self) {}
    }

    /// The file work of a read runs on the blocking pool, never on the
    /// Session task.
    ///
    /// The runtime has one thread, as one Session task has. A test hook
    /// makes the open of the read wait 2 s, as a slow disk does. A
    /// second task on the same thread stands in for the `terminal`
    /// stream: it echoes each key. A thread outside the runtime types a
    /// key every 50 ms during the block. Each echo comes within 500 ms,
    /// and the head of the read comes only after the block.
    ///
    /// The stream then holds no credit. One chunk is in flight: its
    /// send started and waits for credit, and no other send starts. The
    /// reader reads exactly three chunks and stops. One chunk waits at
    /// the send, one in the queue, and one at the reader. The test then
    /// cuts the file to zero bytes and gives credit. Exactly three of
    /// the 16 chunks arrive. The size of the file thus does not move
    /// the memory of the stream.
    ///
    /// Falsification: run `read_file` in a task of the runtime and not
    /// on the blocking pool. The block then stops the echo for 2 s, and
    /// the test goes RED. Let the queue of a read hold two chunks. The
    /// reader then reads four chunks, and the test goes RED. Let the
    /// stream task give up a send after 50 ms. A second send then
    /// starts, and the test goes RED.
    #[tokio::test(flavor = "current_thread")]
    async fn file_work_runs_on_the_blocking_pool() {
        use std::time::{Duration, Instant};
        const BLOCK: Duration = Duration::from_secs(2);
        const CHUNKS: usize = 16;
        const BOUND: Duration = Duration::from_secs(10);

        let (dir, service) = managed();
        let path = dir.path().join("big.bin");
        std::fs::write(&path, vec![0x5a; files_msg::MAX_CHUNK_BYTES * CHUNKS]).expect("write");
        service
            .read_hooks
            .open_delay_ms
            .store(2000, Ordering::Relaxed);

        // The stand-in of the terminal stream: one task that echoes keys.
        let (keys_tx, mut keys_rx) = tokio::sync::mpsc::unbounded_channel::<u32>();
        let (echo_tx, echo_rx) = std::sync::mpsc::channel::<u32>();
        tokio::spawn(async move {
            while let Some(key) = keys_rx.recv().await {
                if echo_tx.send(key).is_err() {
                    break;
                }
            }
        });

        let credit = Arc::new(tokio::sync::Semaphore::new(1));
        let sends = Arc::new(AtomicU64::new(0));
        let ended = Arc::new(AtomicU64::new(0));
        let (sent_tx, mut sent_rx) = tokio::sync::mpsc::unbounded_channel();
        let request = files_msg::encode(&FilesMsg::Read {
            controller: None,
            path: "big.bin".to_string(),
        })
        .expect("the request encodes");
        let started = Instant::now();
        service.serve(CreditStream {
            request: Some(request),
            credit: Arc::clone(&credit),
            sends: Arc::clone(&sends),
            ended: Arc::clone(&ended),
            sent: sent_tx,
        });

        // The person types during the block. The thread measures each
        // echo with the clock of the host, not of the runtime.
        let typist = std::thread::spawn(move || {
            let mut slowest = Duration::ZERO;
            let mut keys = 0u32;
            while started.elapsed() < BLOCK {
                let typed = Instant::now();
                if keys_tx.send(keys).is_err() {
                    return (Duration::MAX, keys);
                }
                match echo_rx.recv_timeout(BOUND) {
                    Ok(echo) if echo == keys => slowest = slowest.max(typed.elapsed()),
                    _ => return (Duration::MAX, keys),
                }
                keys += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            (slowest, keys)
        });
        let (slowest, keys) = tokio::task::spawn_blocking(move || typist.join())
            .await
            .expect("the join task must end")
            .expect("the typist must not panic");
        assert!(
            slowest < Duration::from_millis(500),
            "the terminal stream answers during the block: slowest echo {slowest:?}"
        );
        assert!(keys >= 10, "the keys fell inside the block: {keys}");

        let head = tokio::time::timeout(BOUND, sent_rx.recv())
            .await
            .expect("the head must come")
            .expect("the stream task must send");
        assert!(
            matches!(files_msg::decode(&head), Ok(FilesMsg::ReadBegin { .. })),
            "the head comes first"
        );
        assert!(started.elapsed() >= BLOCK, "the head waits for the block");

        // The first chunk now waits for credit at the send. The reader
        // fills the queue and then holds one chunk of its own.
        let read = &service.read_hooks.chunks_read;
        let deadline = Instant::now() + BOUND;
        while sends.load(Ordering::SeqCst) < 2 || read.load(Ordering::Relaxed) < 3 {
            assert!(Instant::now() < deadline, "the pipeline must fill");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // The pipeline keeps that depth while the credit is out.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            (sends.load(Ordering::SeqCst), ended.load(Ordering::SeqCst)),
            (2, 1),
            "one chunk is in flight: the head went out, and only the first \
             chunk waits at the send"
        );
        assert_eq!(
            read.load(Ordering::Relaxed),
            3,
            "the reader stops after three chunks: one at the send, one in \
             the queue, and one at the reader"
        );
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|file| file.set_len(0))
            .expect("the file must shrink");
        credit.add_permits(CHUNKS + 2);

        let mut chunks = 0usize;
        loop {
            let body = tokio::time::timeout(BOUND, sent_rx.recv())
                .await
                .expect("each message must come")
                .expect("the stream task must send the end");
            match files_msg::decode(&body).expect("each message decodes") {
                FilesMsg::Chunk { .. } => chunks += 1,
                FilesMsg::ReadEnd { size, .. } => {
                    assert_eq!(size, (chunks * files_msg::MAX_CHUNK_BYTES) as u64);
                    break;
                }
                other => panic!("a chunk or the end: {other:?}"),
            }
        }
        assert_eq!(
            chunks, 3,
            "the provider holds one chunk at the reader, one in the queue, \
             and one at the send: {chunks} of {CHUNKS} chunks were read ahead"
        );
    }
}
