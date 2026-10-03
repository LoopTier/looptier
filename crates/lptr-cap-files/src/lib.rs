//! The files capability of LoopTier.
//!
//! A Controller works with the files of a Target over one `files` stream
//! per command. [`files_msg`] holds the messages of that stream. [`fs`]
//! holds the file system work: the path rule, the entry reader, and the
//! error mapping. [`FilesService`] serves one admitted stream: it reads
//! the one request, runs the file work on the blocking pool, and sends
//! the answer while the stream has credit.
//!
//! The Service holds the stream gate and the provider registry. It gives
//! each admitted stream to [`FilesService::serve`] through the
//! [`FilesStream`] trait, so this crate needs no part of the Service.

pub mod files_msg;
pub mod fs;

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

    /// Report that the peer broke the protocol. The Session then closes.
    fn report_violation(&mut self) -> impl Future<Output = ()> + Send;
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

    /// Serve one admitted stream in a task of its own.
    ///
    /// The call must run inside a Tokio runtime. The task ends when the
    /// answer is sent, or when the stream closes.
    pub fn serve<S: FilesStream>(self: &Arc<Self>, stream: S) {
        let service = Arc::clone(self);
        tokio::spawn(async move { service.run(stream).await });
    }

    /// Read the one request of a stream and answer it.
    async fn run<S: FilesStream>(self: Arc<Self>, mut stream: S) {
        let Some(body) = stream.recv().await else {
            return;
        };
        let request = match files_msg::decode(&body) {
            Ok(request) if request.is_request() => request,
            // A body that does not decode, and an answer in the place of
            // the request, break the protocol.
            _ => {
                stream.report_violation().await;
                return;
            }
        };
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
            FilesMsg::Stat { path } => {
                let path = fs::resolve(&home, &path);
                answer_stat(&mut stream, path).await;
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
async fn send_error<S: FilesStream>(stream: &mut S, error: &FileError) -> Result<(), StreamGone> {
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
    }

    impl FilesStream for TestStream {
        async fn send(&mut self, body: Vec<u8>) -> Result<(), StreamGone> {
            self.sent.send(body).map_err(|_| StreamGone)
        }

        async fn recv(&mut self) -> Option<Vec<u8>> {
            (!self.inbound.is_empty()).then(|| self.inbound.remove(0))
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
            })
            .await;
        assert_eq!(answers.try_recv().ok(), Some(b"violation".to_vec()));
    }
}
