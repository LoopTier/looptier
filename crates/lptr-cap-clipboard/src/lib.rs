//! LoopTier clipboard capability.
//!
//! A Controller reads and writes the clipboard of a Target over one
//! `clipboard` stream of the Session. [`clip_msg`] holds the messages of
//! that stream. [`platform`] holds the clipboard of each operating system
//! behind one trait. [`ClipboardService`] serves one admitted stream: it
//! reads the first request, calls the platform on a thread of its own,
//! and answers.
//!
//! The Service owns the stream type. The task therefore reads and writes
//! through [`ClipStream`], which the Service implements for its stream.

pub mod clip_msg;
pub mod platform;

use clip_msg::{CHUNK_LIMIT, ClipMsg, ItemType, Origin, TypeSize, Want};
use platform::{PNG_SIGNATURE, Payload, Platform, PlatformError, Snapshot, retry_busy};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

/// The largest number of Controllers whose full Device ID the Service
/// keeps for the origin of an item.
const MAX_WRITERS: usize = 64;

/// The largest buffer that a `clip_set` reserves before its data
/// arrives, in bytes. The declared size of the peer sets no larger
/// reserve.
const MAX_RESERVE: u64 = 1 << 20;

/// The stream is gone: the Session ended, or the stream closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the stream is gone")]
pub struct StreamGone;

/// One admitted `clipboard` stream, as the stream task sees it.
///
/// The Service implements the trait for its own stream type. A send
/// waits while the credit of the stream is empty.
pub trait ClipStream: Send {
    /// Take the next message body of the peer.
    ///
    /// The answer is nothing when the stream closed.
    fn recv(&mut self) -> impl Future<Output = Option<Vec<u8>>> + Send;

    /// Send one message body.
    fn send(&mut self, body: Vec<u8>) -> impl Future<Output = Result<(), StreamGone>> + Send;

    /// Give the credit of one consumed message back to the peer.
    fn grant_credit(&mut self, bytes: u32) -> impl Future<Output = ()> + Send;

    /// Close the stream after every sent message.
    fn close(&mut self) -> impl Future<Output = ()> + Send;

    /// Report a protocol violation: the Session closes.
    fn report_violation(&mut self) -> impl Future<Output = ()> + Send;
}

/// The Controller of one stream, from the handshake of the Session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// The full Device ID of the Controller.
    pub id: String,
    /// The short Device ID of the Controller.
    pub short_id: String,
}

/// One call of the platform thread.
type Job = Box<dyn FnOnce(&dyn Platform) + Send>;

/// The thread that runs every platform call of one Service.
///
/// The thread starts with the Service. It ends when the Service drops,
/// because the job channel then closes.
#[derive(Debug)]
struct PlatformThread {
    /// The jobs of the thread.
    jobs: Mutex<std::sync::mpsc::Sender<Job>>,
}

impl PlatformThread {
    /// Start the thread with one platform.
    fn start(platform: Arc<dyn Platform>) -> std::io::Result<Self> {
        let (jobs, queue) = std::sync::mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("lptr-clipboard".to_string())
            .spawn(move || {
                while let Ok(job) = queue.recv() {
                    job(platform.as_ref());
                }
            })?;
        Ok(Self {
            jobs: Mutex::new(jobs),
        })
    }

    /// Run one call on the thread and wait for its answer.
    ///
    /// The answer is nothing when the thread is gone.
    async fn call<T: Send + 'static>(
        &self,
        call: impl FnOnce(&dyn Platform) -> T + Send + 'static,
    ) -> Option<T> {
        let (answer, answered) = tokio::sync::oneshot::channel();
        let job: Job = Box::new(move |platform| {
            let _ = answer.send(call(platform));
        });
        self.jobs.lock().ok()?.send(job).ok()?;
        answered.await.ok()
    }
}

/// The sequence state of one Service.
#[derive(Debug, Default)]
struct SeqState {
    /// The change sequence: it rises at every observed change.
    seq: u64,
    /// The digest of the last item that the Service saw or wrote.
    last: Option<[u8; 32]>,
    /// The full Device IDs of the Controllers that wrote, by short ID.
    writers: HashMap<String, String>,
}

/// The clipboard provider of one Service.
///
/// The provider serves each admitted `clipboard` stream in a task. The
/// platform calls run on one thread that lives as long as the provider.
#[derive(Debug)]
pub struct ClipboardService {
    /// The platform thread.
    platform: PlatformThread,
    /// The change sequence and the known writers.
    state: Mutex<SeqState>,
}

impl ClipboardService {
    /// Build the provider over one platform, and start its thread.
    pub fn new(platform: Arc<dyn Platform>) -> std::io::Result<Self> {
        Ok(Self {
            platform: PlatformThread::start(platform)?,
            state: Mutex::new(SeqState::default()),
        })
    }

    /// Build the provider over the clipboard of this system.
    pub fn system() -> std::io::Result<Self> {
        Self::new(platform::system())
    }

    /// Replace the platform of the provider (test hook).
    ///
    /// A new platform thread starts, and the old one ends after its last
    /// call. A black-box test puts a fake clipboard behind a Service of
    /// the test process this way.
    #[cfg(any(test, feature = "test-util"))]
    pub fn use_platform_for_test(&self, platform: Arc<dyn Platform>) -> std::io::Result<()> {
        let fresh = PlatformThread::start(platform)?;
        let jobs = fresh
            .jobs
            .into_inner()
            .map_err(|_| std::io::Error::other("the job lock is poisoned"))?;
        let mut current = self
            .platform
            .jobs
            .lock()
            .map_err(|_| std::io::Error::other("the job lock is poisoned"))?;
        *current = jobs;
        Ok(())
    }

    /// The current change sequence.
    pub fn seq(&self) -> u64 {
        self.state.lock().map(|state| state.seq).unwrap_or(0)
    }

    /// Serve one admitted stream of one Controller.
    ///
    /// The first message is a request. Any other first message, and a
    /// body that does not decode, is a protocol violation: the Session
    /// closes. The stream closes at the end of the exchange.
    pub async fn serve<S: ClipStream>(&self, mut stream: S, peer: Peer) {
        let Some(first) = stream.recv().await else {
            return;
        };
        let request = match clip_msg::decode(&first) {
            Ok(request) if request.is_request() => request,
            Ok(_) | Err(_) => {
                stream.report_violation().await;
                return;
            }
        };
        stream.grant_credit(credit_of(&first)).await;
        let served = match request {
            ClipMsg::ClipGet { want } => self.serve_get(&mut stream, want).await,
            ClipMsg::ClipSet { kind, size } => self.serve_set(&mut stream, &peer, kind, size).await,
            _ => Ok(()),
        };
        if served.is_ok() {
            stream.close().await;
        }
    }

    /// Answer one `clip_get`: the header, the chunks, and the end.
    async fn serve_get<S: ClipStream>(&self, stream: &mut S, want: Want) -> Result<(), StreamGone> {
        let snapshot = match self.read().await {
            Ok(snapshot) => snapshot,
            Err(code) => return send_error(stream, code).await,
        };
        let seq = self.observe(&snapshot);
        let kind = match choose(&snapshot, want) {
            Ok(kind) => kind,
            Err(code) => return send_error(stream, code).await,
        };
        let data = snapshot.data(kind).unwrap_or_default();
        let header = ClipMsg::ClipItem {
            seq,
            origin: self.origin_of(&snapshot),
            types: types_of(&snapshot),
            concealed: snapshot.concealed,
            transient: snapshot.transient,
        };
        send(stream, &header).await?;
        for part in data.chunks(CHUNK_LIMIT) {
            send(
                stream,
                &ClipMsg::Chunk {
                    data: part.to_vec(),
                },
            )
            .await?;
        }
        let end = ClipMsg::ClipEnd {
            kind: Some(kind),
            size: Some(len_u64(data.len())),
            sha256: Sha256::digest(data).to_vec(),
        };
        send(stream, &end).await
    }

    /// Take one `clip_set`: the chunks, the end, the write, and the answer.
    ///
    /// A chunk past the declared size is a protocol violation. So is a
    /// size that the end does not meet, and any other message.
    async fn serve_set<S: ClipStream>(
        &self,
        stream: &mut S,
        peer: &Peer,
        kind: ItemType,
        size: u64,
    ) -> Result<(), StreamGone> {
        let reserve = usize::try_from(size.min(MAX_RESERVE)).unwrap_or(0);
        let mut data = Vec::with_capacity(reserve);
        let sha256 = loop {
            let Some(body) = stream.recv().await else {
                return Err(StreamGone);
            };
            let message = match clip_msg::decode(&body) {
                Ok(message) => message,
                Err(_) => return violation(stream).await,
            };
            stream.grant_credit(credit_of(&body)).await;
            match message {
                ClipMsg::Chunk { data: part }
                    if len_u64(data.len()).saturating_add(len_u64(part.len())) <= size =>
                {
                    data.extend_from_slice(&part);
                }
                ClipMsg::ClipEnd {
                    kind: None,
                    size: None,
                    sha256,
                } => break sha256,
                _ => return violation(stream).await,
            }
        };
        if len_u64(data.len()) != size {
            return violation(stream).await;
        }
        if Sha256::digest(&data).as_slice() != sha256.as_slice() {
            return send_error(stream, lptr_ipc::ERR_HASH_MISMATCH).await;
        }
        if let Err(code) = check_payload(kind, &data) {
            return send_error(stream, code).await;
        }
        let payload = Payload { kind, data };
        let origin = peer.short_id.clone();
        let (written, payload) = match self
            .platform
            .call(move |platform| {
                let written = retry_busy(|| platform.write(&payload, &origin));
                (written, payload)
            })
            .await
        {
            Some(answer) => answer,
            None => return send_error(stream, lptr_ipc::ERR_CLIPBOARD_BUSY).await,
        };
        if let Err(error) = written {
            return send_error(stream, error.code()).await;
        }
        let seq = self.record_write(&payload, peer);
        send(stream, &ClipMsg::ClipDone { seq }).await
    }

    /// Read the clipboard on the platform thread.
    ///
    /// Empty text counts as no text, and an empty image as no image.
    async fn read(&self) -> Result<Snapshot, &'static str> {
        let read = self
            .platform
            .call(|platform| retry_busy(|| platform.read()))
            .await
            .unwrap_or(Err(PlatformError::Busy));
        let mut snapshot = read.map_err(|error| error.code())?;
        snapshot.text = snapshot.text.filter(|text| !text.is_empty());
        snapshot.image = snapshot.image.filter(|image| !image.is_empty());
        Ok(snapshot)
    }

    /// Count an observed item: a new item raises the sequence.
    fn observe(&self, snapshot: &Snapshot) -> u64 {
        let digest = digest_of(snapshot);
        let Ok(mut state) = self.state.lock() else {
            return 0;
        };
        if state.last != Some(digest) {
            state.seq = state.seq.saturating_add(1);
            state.last = Some(digest);
        }
        state.seq
    }

    /// Count a written item: the sequence rises, and the writer is known.
    fn record_write(&self, payload: &Payload, peer: &Peer) -> u64 {
        let mut written = Snapshot {
            origin: Some(peer.short_id.clone()),
            ..Snapshot::default()
        };
        match payload.kind {
            ItemType::Text => written.text = Some(payload.data.clone()),
            ItemType::Image => written.image = Some(payload.data.clone()),
        }
        let Ok(mut state) = self.state.lock() else {
            return 0;
        };
        state.seq = state.seq.saturating_add(1);
        state.last = Some(digest_of(&written));
        if state.writers.len() >= MAX_WRITERS && !state.writers.contains_key(&peer.short_id) {
            state.writers.clear();
        }
        state.writers.insert(peer.short_id.clone(), peer.id.clone());
        state.seq
    }

    /// The origin of an item from its origin mark.
    ///
    /// The mark holds a short Device ID. A Controller that wrote through
    /// this Service gives its full ID too.
    fn origin_of(&self, snapshot: &Snapshot) -> Origin {
        let Some(short_id) = snapshot
            .origin
            .as_ref()
            .filter(|mark| clip_msg::is_id_text(mark))
        else {
            return Origin::Target;
        };
        let id = self
            .state
            .lock()
            .ok()
            .and_then(|state| state.writers.get(short_id).cloned())
            .unwrap_or_else(|| short_id.clone());
        Origin::Controller {
            id,
            short_id: short_id.clone(),
        }
    }
}

/// Pick the type of the answer of a `clip_get`.
///
/// With `any`, text wins over an image.
fn choose(snapshot: &Snapshot, want: Want) -> Result<ItemType, &'static str> {
    match (want, snapshot.text.is_some(), snapshot.image.is_some()) {
        (_, false, false) => Err(lptr_ipc::ERR_CLIPBOARD_EMPTY),
        (Want::Text | Want::Any, true, _) => Ok(ItemType::Text),
        (Want::Text, false, true) => Err(lptr_ipc::ERR_IMAGE_ONLY),
        (Want::Image | Want::Any, _, true) => Ok(ItemType::Image),
        (Want::Image, true, false) => Err(lptr_ipc::ERR_CLIPBOARD_EMPTY),
    }
}

/// The type list of an item: text first, then the image.
fn types_of(snapshot: &Snapshot) -> Vec<TypeSize> {
    [ItemType::Text, ItemType::Image]
        .into_iter()
        .filter_map(|kind| {
            snapshot.data(kind).map(|data| TypeSize {
                kind,
                size: len_u64(data.len()),
            })
        })
        .collect()
}

/// Check the data of an item against its type.
///
/// Text is non-empty UTF-8. An image starts with the PNG signature.
fn check_payload(kind: ItemType, data: &[u8]) -> Result<(), &'static str> {
    match kind {
        ItemType::Text if !data.is_empty() && std::str::from_utf8(data).is_ok() => Ok(()),
        ItemType::Text => Err(lptr_ipc::ERR_NOT_TEXT),
        ItemType::Image if data.starts_with(PNG_SIGNATURE) => Ok(()),
        ItemType::Image => Err(lptr_ipc::ERR_NOT_PNG),
    }
}

/// The digest of an item: every part and every mark.
fn digest_of(snapshot: &Snapshot) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in [
        snapshot.text.as_deref(),
        snapshot.image.as_deref(),
        snapshot.origin.as_deref().map(str::as_bytes),
    ] {
        match part {
            Some(bytes) => {
                hash.update([1]);
                hash.update(len_u64(bytes.len()).to_be_bytes());
                hash.update(bytes);
            }
            None => hash.update([0]),
        }
    }
    hash.update([u8::from(snapshot.concealed), u8::from(snapshot.transient)]);
    hash.finalize().into()
}

/// A length as a `u64`.
fn len_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// The credit of one consumed body.
fn credit_of(body: &[u8]) -> u32 {
    u32::try_from(body.len()).unwrap_or(u32::MAX)
}

/// Encode and send one message.
async fn send<S: ClipStream>(stream: &mut S, msg: &ClipMsg) -> Result<(), StreamGone> {
    let body = clip_msg::encode(msg).map_err(|_| StreamGone)?;
    stream.send(body).await
}

/// Send one `error` message. The exchange ends with it.
async fn send_error<S: ClipStream>(stream: &mut S, code: &str) -> Result<(), StreamGone> {
    send(
        stream,
        &ClipMsg::Error {
            code: code.to_string(),
        },
    )
    .await
}

/// Report a protocol violation of the peer. The stream task ends.
async fn violation<S: ClipStream>(stream: &mut S) -> Result<(), StreamGone> {
    stream.report_violation().await;
    Err(StreamGone)
}

#[cfg(test)]
mod tests {
    use super::*;
    use platform::fake::MemoryPlatform;
    use tokio::sync::mpsc;

    /// The far end of a test stream.
    struct FarEnd {
        /// The bodies that the Controller sends.
        to_task: mpsc::UnboundedSender<Vec<u8>>,
        /// The bodies and events that the task gives.
        from_task: mpsc::UnboundedReceiver<Event>,
    }

    /// What the task did on its stream.
    #[derive(Debug, PartialEq, Eq)]
    enum Event {
        Sent(ClipMsg),
        Credit(u32),
        Closed,
        Violation,
    }

    /// A stream over two channels.
    struct TestStream {
        inbound: mpsc::UnboundedReceiver<Vec<u8>>,
        events: mpsc::UnboundedSender<Event>,
    }

    impl ClipStream for TestStream {
        async fn recv(&mut self) -> Option<Vec<u8>> {
            self.inbound.recv().await
        }
        async fn send(&mut self, body: Vec<u8>) -> Result<(), StreamGone> {
            let msg = clip_msg::decode(&body).map_err(|_| StreamGone)?;
            self.events.send(Event::Sent(msg)).map_err(|_| StreamGone)
        }
        async fn grant_credit(&mut self, bytes: u32) {
            let _ = self.events.send(Event::Credit(bytes));
        }
        async fn close(&mut self) {
            let _ = self.events.send(Event::Closed);
        }
        async fn report_violation(&mut self) {
            let _ = self.events.send(Event::Violation);
        }
    }

    /// A stream and its far end.
    fn stream() -> (TestStream, FarEnd) {
        let (to_task, inbound) = mpsc::unbounded_channel();
        let (events, from_task) = mpsc::unbounded_channel();
        (
            TestStream { inbound, events },
            FarEnd { to_task, from_task },
        )
    }

    /// The Controller of the cases.
    fn peer() -> Peer {
        Peer {
            id: "abcdefghijkl".repeat(4) + "abcd",
            short_id: "abcdefghijkl".to_string(),
        }
    }

    /// Run one exchange and give every message that the task sent.
    async fn exchange(service: &ClipboardService, messages: Vec<ClipMsg>) -> Vec<Event> {
        let (stream, mut far) = stream();
        for msg in &messages {
            far.to_task
                .send(clip_msg::encode(msg).expect("encode"))
                .expect("send");
        }
        drop(far.to_task);
        service.serve(stream, peer()).await;
        let mut events = Vec::new();
        while let Ok(event) = far.from_task.try_recv() {
            if !matches!(event, Event::Credit(_)) {
                events.push(event);
            }
        }
        events
    }

    /// The set messages of one text.
    fn set_messages(data: &[u8]) -> Vec<ClipMsg> {
        vec![
            ClipMsg::ClipSet {
                kind: ItemType::Text,
                size: len_u64(data.len()),
            },
            ClipMsg::Chunk {
                data: data.to_vec(),
            },
            ClipMsg::ClipEnd {
                kind: None,
                size: None,
                sha256: Sha256::digest(data).to_vec(),
            },
        ]
    }

    /// A get gives the header, the chunks, and the end; text wins.
    ///
    /// Falsification: let `choose` prefer the image. The type assertion
    /// goes RED.
    #[tokio::test]
    async fn get_gives_header_chunks_and_end() {
        let fake = Arc::new(MemoryPlatform::new());
        let text = vec![b'a'; CHUNK_LIMIT + 10];
        fake.put(Snapshot {
            text: Some(text.clone()),
            image: Some(PNG_SIGNATURE.to_vec()),
            ..Snapshot::default()
        });
        let service = ClipboardService::new(fake).expect("service");
        let events = exchange(&service, vec![ClipMsg::ClipGet { want: Want::Any }]).await;
        assert_eq!(events.len(), 5, "{events:?}");
        assert_eq!(
            events[0],
            Event::Sent(ClipMsg::ClipItem {
                seq: 1,
                origin: Origin::Target,
                types: vec![
                    TypeSize {
                        kind: ItemType::Text,
                        size: len_u64(text.len()),
                    },
                    TypeSize {
                        kind: ItemType::Image,
                        size: 8,
                    },
                ],
                concealed: false,
                transient: false,
            })
        );
        assert_eq!(
            events[3],
            Event::Sent(ClipMsg::ClipEnd {
                kind: Some(ItemType::Text),
                size: Some(len_u64(text.len())),
                sha256: Sha256::digest(&text).to_vec(),
            })
        );
        assert_eq!(events[4], Event::Closed);
    }

    /// A set writes the text with the origin mark and raises the sequence.
    ///
    /// The next get reports the Controller with its full ID. A get of
    /// the same item keeps the sequence.
    ///
    /// Falsification: drop the sequence rise of `record_write`. The
    /// `clip_done` assertion goes RED.
    #[tokio::test]
    async fn set_writes_with_the_origin_mark() {
        let fake = Arc::new(MemoryPlatform::new());
        let service = ClipboardService::new(fake.clone()).expect("service");
        let events = exchange(&service, set_messages(b"hello")).await;
        assert_eq!(
            events,
            [Event::Sent(ClipMsg::ClipDone { seq: 1 }), Event::Closed]
        );
        let item = fake.item();
        assert_eq!(item.text.as_deref(), Some(&b"hello"[..]));
        assert_eq!(item.origin.as_deref(), Some("abcdefghijkl"));
        let events = exchange(&service, vec![ClipMsg::ClipGet { want: Want::Text }]).await;
        let Event::Sent(ClipMsg::ClipItem { seq, origin, .. }) = &events[0] else {
            panic!("a header first: {events:?}");
        };
        assert_eq!(*seq, 1, "the written item is no new change");
        assert_eq!(
            *origin,
            Origin::Controller {
                id: peer().id,
                short_id: peer().short_id,
            }
        );
        let events = exchange(&service, set_messages(b"again")).await;
        assert_eq!(events[0], Event::Sent(ClipMsg::ClipDone { seq: 2 }));
    }

    /// A wrong hash, bad text, and an empty clipboard give their codes.
    #[tokio::test]
    async fn refusals_give_their_codes() {
        let fake = Arc::new(MemoryPlatform::new());
        let service = ClipboardService::new(fake.clone()).expect("service");
        let error = |code: &str| {
            Event::Sent(ClipMsg::Error {
                code: code.to_string(),
            })
        };
        let events = exchange(&service, vec![ClipMsg::ClipGet { want: Want::Any }]).await;
        assert_eq!(events, [error("empty"), Event::Closed]);

        let mut wrong = set_messages(b"hello");
        wrong[2] = ClipMsg::ClipEnd {
            kind: None,
            size: None,
            sha256: vec![0; 32],
        };
        let events = exchange(&service, wrong).await;
        assert_eq!(events, [error("hash_mismatch"), Event::Closed]);

        let events = exchange(&service, set_messages(&[0xff, 0xfe])).await;
        assert_eq!(events, [error("not_text"), Event::Closed]);
        assert_eq!(fake.writes(), 0, "no refused item reaches the clipboard");

        fake.fail_with(Some(PlatformError::NoDisplay));
        let events = exchange(&service, vec![ClipMsg::ClipGet { want: Want::Any }]).await;
        assert_eq!(events, [error("no_display"), Event::Closed]);
    }

    /// A first message that is no request, and a chunk past the size,
    /// are protocol violations.
    #[tokio::test]
    async fn violations_close_the_session() {
        let service = ClipboardService::new(Arc::new(MemoryPlatform::new())).expect("service");
        let events = exchange(&service, vec![ClipMsg::ClipDone { seq: 1 }]).await;
        assert_eq!(events, [Event::Violation]);
        let mut long = set_messages(b"hello");
        long[0] = ClipMsg::ClipSet {
            kind: ItemType::Text,
            size: 2,
        };
        let events = exchange(&service, long).await;
        assert_eq!(events, [Event::Violation]);
    }
}
