//! LoopTier clipboard capability.
//!
//! A Controller reads and writes the clipboard of a Target over one
//! `clipboard` stream of the Session. [`clip_msg`] holds the messages of
//! that stream. [`platform`] holds the clipboard of each operating system
//! behind one trait. [`ClipboardService`] serves one admitted stream: it
//! reads the first request, asks the platform actor, and answers. One
//! actor thread owns the platform for the life of the Service.
//!
//! The Service owns the stream type. The task therefore reads and writes
//! through [`ClipStream`], which the Service implements for its stream.

pub mod clip_msg;
pub mod platform;

use clip_msg::{CHUNK_LIMIT, ClipMsg, ItemType, Origin, TypeSize, Want};
use platform::{PNG_SIGNATURE, Payload, Platform, PlatformError, Snapshot, retry_busy};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};
use tokio::sync::{oneshot, watch};

/// The selection generations that the actor publishes to every watch.
type Changes = Arc<watch::Sender<u64>>;

/// The largest buffer that a `clip_set` reserves before its data
/// arrives, in bytes. The declared size of the peer sets no larger
/// reserve.
const MAX_RESERVE: u64 = 1 << 20;

/// The longest wait of a stop for the actor thread.
///
/// A thread that is still busy after this time is left to end alone.
/// The stop of the Service then goes on.
pub const ACTOR_STOP_WAIT: Duration = Duration::from_secs(3);

/// The pause between two checks of the actor thread at a stop.
const STOP_POLL: Duration = Duration::from_millis(5);

/// The longest wait with no progress for the close of the Controller
/// after the end of a get.
///
/// The close of this end drops the messages that still wait for the
/// credit of the Controller. The Controller closes the stream when it
/// read the end. Each credit of the Controller starts the wait again. A
/// Controller that gives no credit and no close for this time loses the
/// stream.
pub const CLOSE_WAIT: Duration = Duration::from_secs(30);

/// The number of times that a watch reads again after a busy read.
///
/// A change whose reads all stay busy is passed over with one
/// `clip_skip`. The watch goes on.
pub const WATCH_BUSY_RETRIES: u32 = 3;

/// The pause of a watch before each new read after a busy read.
pub const WATCH_BUSY_PAUSE: Duration = Duration::from_millis(250);

/// The stream is gone: the Session ended, or the stream closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the stream is gone")]
pub struct StreamGone;

/// One event of the peer on a stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inbound {
    /// One message body of the peer.
    Body(Vec<u8>),
    /// The peer gave credit back: the messages that wait move on.
    Credit,
    /// The stream closed.
    Closed,
}

/// One admitted `clipboard` stream, as the stream task sees it.
///
/// The Service implements the trait for its own stream type. A send
/// waits while the credit of the stream is empty.
pub trait ClipStream: Send {
    /// Take the next event of the peer: a body, a credit, or the close.
    fn next_event(&mut self) -> impl Future<Output = Inbound> + Send;

    /// Take the next message body of the peer.
    ///
    /// A credit event carries no body. The answer is nothing when the
    /// stream closed.
    fn recv(&mut self) -> impl Future<Output = Option<Vec<u8>>> + Send {
        async move {
            loop {
                match self.next_event().await {
                    Inbound::Body(body) => return Some(body),
                    Inbound::Credit => {}
                    Inbound::Closed => return None,
                }
            }
        }
    }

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

/// Find the full Device ID of a short Device ID.
///
/// The Service answers from its trusted Point records. An unknown or an
/// ambiguous short ID gives nothing.
pub type Resolver = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// One read with the sequence of its item.
#[derive(Debug, Clone)]
struct Counted {
    /// The item.
    snapshot: Snapshot,
    /// The change sequence of the item.
    seq: u64,
}

/// One request to the platform actor.
enum Command {
    /// Read the current item and count it.
    Read(oneshot::Sender<Result<Counted, PlatformError>>),
    /// Install one item and count the write.
    Write {
        /// The item.
        payload: Payload,
        /// The short ID of the writer: the value of the origin mark.
        origin: String,
        /// The answer: the sequence after the write.
        answer: oneshot::Sender<Result<u64, PlatformError>>,
    },
    /// Replace the platform (test hook).
    #[cfg(any(test, feature = "test-util"))]
    Swap(Box<dyn Platform>),
    /// Give up the selection and end the actor.
    Stop,
}

/// The sequence state of the actor.
///
/// The sequence rises by each selection change of the platform. The
/// generation of the platform counts these changes, also for an
/// identical content. Several changes between two requests therefore
/// raise the sequence by their number.
#[derive(Debug, Default)]
struct SeqState {
    /// The change sequence.
    seq: u64,
    /// The selection generation of the last counted item.
    generation: u64,
}

impl SeqState {
    /// Count an observed item: each change since the last count raises
    /// the sequence.
    fn observe(&mut self, generation: u64) -> u64 {
        let changes = self.advance(generation);
        self.seq = self.seq.saturating_add(changes);
        self.seq
    }

    /// Count a written item: the write and each earlier change raise the
    /// sequence.
    fn record_write(&mut self, generation: u64) -> u64 {
        let changes = self.advance(generation).max(1);
        self.seq = self.seq.saturating_add(changes);
        self.seq
    }

    /// Take a new generation and return the number of its changes.
    ///
    /// A generation below the last one comes from a new platform. It
    /// counts as one change.
    fn advance(&mut self, generation: u64) -> u64 {
        let changes = generation.checked_sub(self.generation).unwrap_or(1);
        self.generation = generation;
        changes
    }

    /// Count the generations of a new platform from zero.
    #[cfg(any(test, feature = "test-util"))]
    fn restart(&mut self) {
        self.generation = 0;
    }
}

/// The actor thread that owns the platform of one Service.
///
/// The actor makes every platform call in one serialized loop. It
/// assigns each sequence number in that loop before it answers. Between
/// two requests it gives the platform event passes, so an owned
/// selection serves later paste requests. At the stop it gives up the
/// selection, and the Service joins the thread.
///
/// While a watch listens, the actor gives the platform an event pass at
/// least every [`platform::PUMP_TICK`]. After each pass it publishes the
/// selection generation, so each watch learns of each change.
fn run_actor(
    mut platform: Box<dyn Platform>,
    commands: mpsc::Receiver<Command>,
    seq: Arc<AtomicU64>,
    changes: Changes,
) {
    let mut state = SeqState::default();
    loop {
        let watched = changes.receiver_count() > 0;
        let command = if platform.needs_pump() || watched {
            match commands.recv_timeout(platform::PUMP_TICK) {
                Ok(command) => Some(command),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        } else {
            match commands.recv() {
                Ok(command) => Some(command),
                Err(mpsc::RecvError) => break,
            }
        };
        // The pending events come first. A read then sees the newest
        // selection, and a write follows every earlier change.
        platform.pump();
        match command {
            Some(Command::Read(answer)) => {
                let read = retry_busy(|| platform.read()).map(|snapshot| {
                    let seq = state.observe(snapshot.generation);
                    Counted { snapshot, seq }
                });
                seq.store(state.seq, Ordering::SeqCst);
                let _ = answer.send(read);
            }
            Some(Command::Write {
                payload,
                origin,
                answer,
            }) => {
                let written = retry_busy(|| platform.write(&payload, &origin))
                    .map(|generation| state.record_write(generation));
                seq.store(state.seq, Ordering::SeqCst);
                let _ = answer.send(written);
            }
            #[cfg(any(test, feature = "test-util"))]
            Some(Command::Swap(next)) => {
                platform.stop();
                platform = next;
                state.restart();
            }
            Some(Command::Stop) => break,
            None => {}
        }
        let generation = platform.generation();
        changes.send_if_modified(|seen| {
            let changed = *seen != generation;
            *seen = generation;
            changed
        });
    }
    platform.stop();
}

/// The handle of the platform actor.
#[derive(Debug)]
struct PlatformActor {
    /// The requests of the actor.
    commands: Mutex<mpsc::Sender<Command>>,
    /// The thread of the actor until the stop joins it.
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl std::fmt::Debug for Command {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Command::Read(_) => "read",
            Command::Write { .. } => "write",
            #[cfg(any(test, feature = "test-util"))]
            Command::Swap(_) => "swap",
            Command::Stop => "stop",
        };
        f.write_str(name)
    }
}

impl PlatformActor {
    /// Start the actor with one platform.
    fn start(
        platform: Box<dyn Platform>,
        seq: Arc<AtomicU64>,
        changes: Changes,
    ) -> std::io::Result<Self> {
        let (commands, queue) = mpsc::channel::<Command>();
        let thread = std::thread::Builder::new()
            .name("lptr-clipboard".to_string())
            .spawn(move || run_actor(platform, queue, seq, changes))?;
        Ok(Self {
            commands: Mutex::new(commands),
            thread: Mutex::new(Some(thread)),
        })
    }

    /// Give one request to the actor.
    ///
    /// The answer is false when the actor is gone.
    fn send(&self, command: Command) -> bool {
        self.commands
            .lock()
            .map(|commands| commands.send(command).is_ok())
            .unwrap_or(false)
    }

    /// Stop the actor and join its thread.
    ///
    /// The wait for the thread ends after [`ACTOR_STOP_WAIT`]. A thread
    /// that still runs then is left to end alone. A second call does
    /// nothing.
    fn stop(&self) {
        self.send(Command::Stop);
        let thread = self.thread.lock().ok().and_then(|mut thread| thread.take());
        let Some(thread) = thread else {
            return;
        };
        let deadline = Instant::now() + ACTOR_STOP_WAIT;
        while !thread.is_finished() && Instant::now() < deadline {
            std::thread::sleep(STOP_POLL);
        }
        if thread.is_finished() {
            let _ = thread.join();
        }
    }
}

/// A fault that a test makes the provider put in its answers.
///
/// A black-box test checks the Controller against a wrong Target this
/// way.
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AnswerFault {
    /// Honest answers.
    #[default]
    None,
    /// The end of an item carries a wrong hash.
    WrongHash,
    /// The data and the end carry the other type of the item, when the
    /// item holds it.
    OtherType,
    /// The header gives each type one byte more than its data holds.
    HeaderSize,
    /// The chunks hold one byte less than the end gives.
    ShortData,
}

/// One running watch, so a revoke can end it.
#[derive(Debug)]
struct WatchEntry {
    /// The number of the watch in the list.
    id: u64,
    /// The full Device ID of the Controller of the watch.
    peer: String,
    /// The end signal. The watch drops its receiver after its stream
    /// closed.
    end: Arc<watch::Sender<bool>>,
}

/// The place of one watch in the list of the provider.
///
/// The drop takes the watch out of the list.
struct WatchSlot<'a> {
    /// The list of the provider.
    list: &'a Mutex<Vec<WatchEntry>>,
    /// The number of the watch.
    id: u64,
}

impl Drop for WatchSlot<'_> {
    fn drop(&mut self) {
        if let Ok(mut list) = self.list.lock() {
            list.retain(|entry| entry.id != self.id);
        }
    }
}

/// The clipboard provider of one Service.
///
/// The provider serves each admitted `clipboard` stream in a task. One
/// actor thread owns the platform and lives until [`ClipboardService::stop`]
/// or the drop of the provider.
pub struct ClipboardService {
    /// The platform actor.
    actor: PlatformActor,
    /// The newest sequence of the actor.
    seq: Arc<AtomicU64>,
    /// The selection generations of the actor, for the watches.
    changes: Changes,
    /// The lookup of a full Device ID in the trusted Point records.
    resolver: Resolver,
    /// The running watches.
    watches: Mutex<Vec<WatchEntry>>,
    /// The number of the next watch.
    next_watch: AtomicU64,
    /// The fault of the answers (test hook).
    #[cfg(any(test, feature = "test-util"))]
    fault: Mutex<AnswerFault>,
}

impl std::fmt::Debug for ClipboardService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClipboardService")
            .field("actor", &self.actor)
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

impl ClipboardService {
    /// Build the provider over one platform, and start its actor.
    ///
    /// `resolver` finds the full Device ID of the short ID in an origin
    /// mark.
    pub fn new(platform: Box<dyn Platform>, resolver: Resolver) -> std::io::Result<Self> {
        let seq = Arc::new(AtomicU64::new(0));
        let changes = Arc::new(watch::Sender::new(0));
        Ok(Self {
            actor: PlatformActor::start(platform, Arc::clone(&seq), Arc::clone(&changes))?,
            seq,
            changes,
            resolver,
            watches: Mutex::new(Vec::new()),
            next_watch: AtomicU64::new(0),
            #[cfg(any(test, feature = "test-util"))]
            fault: Mutex::new(AnswerFault::None),
        })
    }

    /// Build the provider over the clipboard of this system.
    pub fn system(resolver: Resolver) -> std::io::Result<Self> {
        Self::new(platform::system(), resolver)
    }

    /// Replace the platform of the provider (test hook).
    ///
    /// The actor stops the old platform and keeps the sequence. A
    /// black-box test puts a fake clipboard behind a Service of the test
    /// process this way.
    #[cfg(any(test, feature = "test-util"))]
    pub fn use_platform_for_test(&self, platform: Box<dyn Platform>) -> std::io::Result<()> {
        if self.actor.send(Command::Swap(platform)) {
            Ok(())
        } else {
            Err(std::io::Error::other("the clipboard actor is gone"))
        }
    }

    /// Put one fault in the later answers of the provider (test hook).
    #[cfg(any(test, feature = "test-util"))]
    pub fn answer_fault_for_test(&self, fault: AnswerFault) {
        if let Ok(mut current) = self.fault.lock() {
            *current = fault;
        }
    }

    /// The type and the hash of one answer, with the fault of a test.
    #[cfg(any(test, feature = "test-util"))]
    fn with_fault(&self, snapshot: &Snapshot, kind: ItemType) -> (ItemType, Option<Vec<u8>>) {
        let fault = self.fault.lock().map(|fault| *fault).unwrap_or_default();
        let other = match kind {
            ItemType::Text => ItemType::Image,
            ItemType::Image => ItemType::Text,
        };
        match fault {
            AnswerFault::WrongHash => (kind, Some(vec![0; 32])),
            AnswerFault::OtherType if snapshot.data(other).is_some() => (other, None),
            _ => (kind, None),
        }
    }

    /// The type and the hash of one answer: no fault outside the tests.
    #[cfg(not(any(test, feature = "test-util")))]
    fn with_fault(&self, _snapshot: &Snapshot, kind: ItemType) -> (ItemType, Option<Vec<u8>>) {
        (kind, None)
    }

    /// The type list of a header, with the fault of a test.
    #[cfg(any(test, feature = "test-util"))]
    fn header_types(&self, snapshot: &Snapshot) -> Vec<TypeSize> {
        let mut types = types_of(snapshot);
        if self
            .fault
            .lock()
            .is_ok_and(|fault| *fault == AnswerFault::HeaderSize)
        {
            for entry in &mut types {
                entry.size = entry.size.saturating_add(1);
            }
        }
        types
    }

    /// The type list of a header: no fault outside the tests.
    #[cfg(not(any(test, feature = "test-util")))]
    fn header_types(&self, snapshot: &Snapshot) -> Vec<TypeSize> {
        types_of(snapshot)
    }

    /// The bytes that the chunks carry, with the fault of a test.
    #[cfg(any(test, feature = "test-util"))]
    fn sent_bytes<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        if self
            .fault
            .lock()
            .is_ok_and(|fault| *fault == AnswerFault::ShortData)
        {
            return &data[..data.len().saturating_sub(1)];
        }
        data
    }

    /// The bytes that the chunks carry: no fault outside the tests.
    #[cfg(not(any(test, feature = "test-util")))]
    fn sent_bytes<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        data
    }

    /// The current change sequence.
    pub fn seq(&self) -> u64 {
        self.seq.load(Ordering::SeqCst)
    }

    /// Stop the platform actor and join its thread.
    ///
    /// The actor gives up an owned selection first. A later request gets
    /// `clipboard_busy`. The Service calls this at its stop. The call
    /// returns after [`ACTOR_STOP_WAIT`] at most.
    pub fn stop(&self) {
        self.actor.stop();
    }

    /// End every watch of one Controller with [`clip_msg::END_GRANT_REVOKED`].
    ///
    /// The Service calls this at a revoke of the grant of the Controller,
    /// before the Session ends. Each watch sends the end on its own
    /// stream and closes the stream. The call waits for those closes
    /// within `bound`. The answer is the number of ended watches.
    pub async fn end_watches_of(&self, peer_id: &str, bound: Duration) -> usize {
        let ends: Vec<Arc<watch::Sender<bool>>> = match self.watches.lock() {
            Ok(list) => list
                .iter()
                .filter(|entry| entry.peer == peer_id)
                .map(|entry| Arc::clone(&entry.end))
                .collect(),
            Err(_) => return 0,
        };
        for end in &ends {
            end.send_replace(true);
        }
        let closed = async {
            for end in &ends {
                end.closed().await;
            }
        };
        let _ = tokio::time::timeout(bound, closed).await;
        ends.len()
    }

    /// Put one watch of a Controller in the list.
    ///
    /// The answer holds the place in the list and the end signal.
    fn register_watch(&self, peer: &Peer) -> (WatchSlot<'_>, watch::Receiver<bool>) {
        let id = self.next_watch.fetch_add(1, Ordering::SeqCst);
        let (end, ended) = watch::channel(false);
        if let Ok(mut list) = self.watches.lock() {
            list.push(WatchEntry {
                id,
                peer: peer.id.clone(),
                end: Arc::new(end),
            });
        }
        let slot = WatchSlot {
            list: &self.watches,
            id,
        };
        (slot, ended)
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
            ClipMsg::ClipWatch { include_concealed } => {
                self.serve_watch(&mut stream, &peer, include_concealed)
                    .await
            }
            _ => Ok(()),
        };
        if served.is_ok() {
            stream.close().await;
        }
    }

    /// Answer one `clip_get`: the header, the chunks, and the end.
    ///
    /// The stream closes after the close of the Controller, so no
    /// message that waits for credit is lost.
    async fn serve_get<S: ClipStream>(&self, stream: &mut S, want: Want) -> Result<(), StreamGone> {
        let Counted { snapshot, seq } = match self.read().await {
            Ok(counted) => counted,
            Err(code) => return send_error(stream, code).await,
        };
        let kind = match choose(&snapshot, want) {
            Ok(kind) => kind,
            Err(code) => return send_error(stream, code).await,
        };
        self.send_item(stream, &snapshot, seq, &[kind]).await?;
        wait_for_close(stream).await
    }

    /// Serve one `clip_watch`: the current item first, then one item for
    /// each change, until the Controller closes the stream.
    ///
    /// The task reads the clipboard again only after the last item left
    /// in full. The newest item thus replaces every change in between,
    /// and the stream holds one pending item at most. The chunks of two
    /// items never mix. An item sends each of its types: the text first,
    /// then the image. A concealed or transient item sends its header
    /// alone unless `include_concealed` is set.
    ///
    /// An empty item and a bad representation send nothing. A busy read
    /// gets [`WATCH_BUSY_RETRIES`] more reads, each after
    /// [`WATCH_BUSY_PAUSE`]. A change that stays busy sends one
    /// `clip_skip`. Any other read error ends the watch with its code. A
    /// revoke of the grant ends it with [`clip_msg::END_GRANT_REVOKED`].
    async fn serve_watch<S: ClipStream>(
        &self,
        stream: &mut S,
        peer: &Peer,
        include_concealed: bool,
    ) -> Result<(), StreamGone> {
        let (_slot, mut ended) = self.register_watch(peer);
        let mut changes = self.changes.subscribe();
        let mut last = None;
        loop {
            changes.borrow_and_update();
            match self.watch_read(&mut ended).await {
                WatchRead::Item(Counted { snapshot, seq })
                    if last != Some(seq) && !snapshot.is_empty() =>
                {
                    last = Some(seq);
                    let hidden = (snapshot.concealed || snapshot.transient) && !include_concealed;
                    let kinds: Vec<ItemType> = if hidden {
                        Vec::new()
                    } else {
                        types_of(&snapshot).iter().map(|entry| entry.kind).collect()
                    };
                    self.send_item(stream, &snapshot, seq, &kinds).await?;
                }
                WatchRead::Item(_) => {}
                WatchRead::Failed(code) if watch_skips(code) => {}
                WatchRead::Failed(code) if code == lptr_ipc::ERR_CLIPBOARD_BUSY => {
                    let skip = ClipMsg::ClipSkip {
                        code: code.to_string(),
                    };
                    send(stream, &skip).await?;
                }
                WatchRead::Failed(code) => return send_error(stream, code).await,
                WatchRead::Revoked => return end_revoked(stream).await,
            }
            match next_change(stream, &mut changes, &mut ended).await? {
                Next::Change => {}
                Next::Closed => return Ok(()),
                Next::Revoked => return end_revoked(stream).await,
            }
        }
    }

    /// Read the item of one change of a watch.
    ///
    /// A busy read gets [`WATCH_BUSY_RETRIES`] more reads, each after
    /// [`WATCH_BUSY_PAUSE`]. A revoke ends the pauses.
    async fn watch_read(&self, ended: &mut watch::Receiver<bool>) -> WatchRead {
        let mut retries = 0;
        loop {
            match self.read().await {
                Ok(counted) => return WatchRead::Item(counted),
                Err(code)
                    if code == lptr_ipc::ERR_CLIPBOARD_BUSY && retries < WATCH_BUSY_RETRIES =>
                {
                    retries += 1;
                }
                Err(code) => return WatchRead::Failed(code),
            }
            tokio::select! {
                () = tokio::time::sleep(WATCH_BUSY_PAUSE) => {}
                () = revoked(ended) => return WatchRead::Revoked,
            }
        }
    }

    /// Send one item: the header, then the chunks and the end of each
    /// type in `kinds`, in that order.
    ///
    /// With no type the header goes alone: the item of a watch that the
    /// Controller does not show.
    async fn send_item<S: ClipStream>(
        &self,
        stream: &mut S,
        snapshot: &Snapshot,
        seq: u64,
        kinds: &[ItemType],
    ) -> Result<(), StreamGone> {
        let header = ClipMsg::ClipItem {
            seq,
            origin: self.origin_of(snapshot),
            types: self.header_types(snapshot),
            concealed: snapshot.concealed,
            transient: snapshot.transient,
        };
        send(stream, &header).await?;
        for &kind in kinds {
            let (kind, spoiled) = self.with_fault(snapshot, kind);
            let data = snapshot.data(kind).unwrap_or_default();
            for part in self.sent_bytes(data).chunks(CHUNK_LIMIT) {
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
                sha256: spoiled.unwrap_or_else(|| Sha256::digest(data).to_vec()),
            };
            send(stream, &end).await?;
        }
        Ok(())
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
        match self.write(Payload { kind, data }, &peer.short_id).await {
            Ok(seq) => send(stream, &ClipMsg::ClipDone { seq }).await,
            Err(code) => send_error(stream, code).await,
        }
    }

    /// Install one item through the actor and give its sequence.
    ///
    /// `origin` is the short ID of the writer: the value of the origin
    /// mark.
    async fn write(&self, payload: Payload, origin: &str) -> Result<u64, &'static str> {
        let (answer, answered) = oneshot::channel();
        let command = Command::Write {
            payload,
            origin: origin.to_string(),
            answer,
        };
        if !self.actor.send(command) {
            return Err(lptr_ipc::ERR_CLIPBOARD_BUSY);
        }
        match answered.await {
            Ok(written) => written.map_err(|error| error.code()),
            Err(_) => Err(lptr_ipc::ERR_CLIPBOARD_BUSY),
        }
    }

    /// Read the clipboard through the actor.
    ///
    /// Empty text counts as no text, and an empty image as no image.
    /// Every other representation must hold its type: text is UTF-8,
    /// and an image starts with the PNG signature.
    async fn read(&self) -> Result<Counted, &'static str> {
        let (answer, answered) = oneshot::channel();
        if !self.actor.send(Command::Read(answer)) {
            return Err(lptr_ipc::ERR_CLIPBOARD_BUSY);
        }
        let read = answered.await.unwrap_or(Err(PlatformError::Busy));
        let Counted { mut snapshot, seq } = read.map_err(|error| error.code())?;
        snapshot.text = snapshot.text.filter(|text| !text.is_empty());
        snapshot.image = snapshot.image.filter(|image| !image.is_empty());
        for kind in [ItemType::Text, ItemType::Image] {
            if let Some(data) = snapshot.data(kind) {
                check_payload(kind, data)?;
            }
        }
        Ok(Counted { snapshot, seq })
    }

    /// The origin of an item from its origin mark.
    ///
    /// The mark holds a short Device ID. The trusted Point records give
    /// the full ID. A mark that no record resolves counts as an item of
    /// the Target. `origin.id` thus always holds a full Device ID.
    fn origin_of(&self, snapshot: &Snapshot) -> Origin {
        let Some(short_id) = snapshot
            .origin
            .as_ref()
            .filter(|mark| clip_msg::is_id_text(mark))
        else {
            return Origin::Target;
        };
        match (self.resolver)(short_id) {
            Some(id) => Origin::Controller {
                id,
                short_id: short_id.clone(),
            },
            None => Origin::Target,
        }
    }
}

impl Drop for ClipboardService {
    fn drop(&mut self) {
        self.actor.stop();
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

/// A length as a `u64`.
fn len_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// The credit of one consumed body.
fn credit_of(body: &[u8]) -> u32 {
    u32::try_from(body.len()).unwrap_or(u32::MAX)
}

/// Wait for the close of the Controller after the last message.
///
/// The messages that wait for credit then reach the Controller before
/// the close. A body of the Controller after the end is a protocol
/// violation. Each credit starts the wait again. The wait ends after
/// [`CLOSE_WAIT`] with no credit and no close.
async fn wait_for_close<S: ClipStream>(stream: &mut S) -> Result<(), StreamGone> {
    loop {
        match tokio::time::timeout(CLOSE_WAIT, stream.next_event()).await {
            Ok(Inbound::Credit) => {}
            Ok(Inbound::Body(_)) => return violation(stream).await,
            Ok(Inbound::Closed) | Err(_) => return Ok(()),
        }
    }
}

/// Return true for a read error that a watch passes over.
///
/// An empty item and an item of a bad representation show nothing. The
/// watch then waits for the next change.
fn watch_skips(code: &str) -> bool {
    [
        lptr_ipc::ERR_CLIPBOARD_EMPTY,
        lptr_ipc::ERR_NOT_TEXT,
        lptr_ipc::ERR_NOT_PNG,
    ]
    .contains(&code)
}

/// The read of one change of a watch.
#[derive(Debug)]
enum WatchRead {
    /// The item of the change.
    Item(Counted),
    /// The read failed with this code.
    Failed(&'static str),
    /// A revoke of the grant ended the watch.
    Revoked,
}

/// What a watch waits for between two items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    /// The clipboard changed.
    Change,
    /// The Controller closed the stream, or the stream broke.
    Closed,
    /// A revoke of the grant ended the watch.
    Revoked,
}

/// Wait for the next change of the clipboard, the close of the
/// Controller, or a revoke.
///
/// A body of the Controller is a protocol violation. The stream task
/// also ends when the actor is gone.
async fn next_change<S: ClipStream>(
    stream: &mut S,
    changes: &mut watch::Receiver<u64>,
    ended: &mut watch::Receiver<bool>,
) -> Result<Next, StreamGone> {
    loop {
        // Each wait can stop at any point: a change stays marked, and a
        // stream event stays in its queue.
        tokio::select! {
            () = revoked(ended) => return Ok(Next::Revoked),
            changed = changes.changed() => {
                return match changed {
                    Ok(()) => Ok(Next::Change),
                    Err(_) => send_error(stream, lptr_ipc::ERR_CLIPBOARD_BUSY)
                        .await
                        .map(|()| Next::Closed),
                };
            }
            event = stream.next_event() => match event {
                Inbound::Credit => {}
                Inbound::Body(_) => return violation(stream).await.map(|()| Next::Closed),
                Inbound::Closed => return Ok(Next::Closed),
            },
        }
    }
}

/// Wait until a revoke ends the watch.
///
/// The end signal lives as long as the watch, so a closed signal never
/// ends the wait.
async fn revoked(ended: &mut watch::Receiver<bool>) {
    if ended.wait_for(|ended| *ended).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// End a watch at a revoke of the grant of its Controller.
///
/// The end code goes out first, and the stream then closes. The end of
/// the call drops the end signal, so the revoke goes on.
async fn end_revoked<S: ClipStream>(stream: &mut S) -> Result<(), StreamGone> {
    send_error(stream, clip_msg::END_GRANT_REVOKED).await?;
    stream.close().await;
    Ok(())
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
        /// The bodies and credits that the Controller sends.
        to_task: mpsc::UnboundedSender<Inbound>,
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
        inbound: mpsc::UnboundedReceiver<Inbound>,
        events: mpsc::UnboundedSender<Event>,
    }

    impl ClipStream for TestStream {
        async fn next_event(&mut self) -> Inbound {
            self.inbound.recv().await.unwrap_or(Inbound::Closed)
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

    /// The trusted Point records of the cases: the Controller alone.
    fn records() -> Resolver {
        Arc::new(|short_id| (short_id == peer().short_id).then(|| peer().id))
    }

    /// A provider over a fake clipboard.
    fn service_over(fake: &Arc<MemoryPlatform>) -> ClipboardService {
        ClipboardService::new(Box::new(Arc::clone(fake)), records()).expect("service")
    }

    /// Wait at most two seconds for a condition.
    async fn eventually(check: impl Fn() -> bool) -> bool {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if check() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        check()
    }

    /// Run one exchange and give every message that the task sent.
    async fn exchange(service: &ClipboardService, messages: Vec<ClipMsg>) -> Vec<Event> {
        let (stream, mut far) = stream();
        for msg in &messages {
            far.to_task
                .send(Inbound::Body(clip_msg::encode(msg).expect("encode")))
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
        let service = service_over(&fake);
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
    /// The next get reports the Controller with the full ID of its
    /// trusted record. A get of the same item keeps the sequence.
    ///
    /// Falsification: drop the sequence rise of `record_write`. The
    /// `clip_done` assertion goes RED.
    #[tokio::test]
    async fn set_writes_with_the_origin_mark() {
        let fake = Arc::new(MemoryPlatform::new());
        let service = service_over(&fake);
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
        let service = service_over(&fake);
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
        let service = service_over(&Arc::new(MemoryPlatform::new()));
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

    /// The actor acknowledges an installed selection. It serves later
    /// paste requests while it owns the selection, and it gives the
    /// selection up at the stop.
    ///
    /// Falsification: skip `platform.pump()` in `run_actor`. The served
    /// count stays at zero and the case goes RED.
    #[tokio::test]
    async fn actor_owns_serves_and_stops() {
        let fake = Arc::new(MemoryPlatform::new());
        let service = service_over(&fake);
        let events = exchange(&service, set_messages(b"hello")).await;
        assert_eq!(events[0], Event::Sent(ClipMsg::ClipDone { seq: 1 }));
        assert!(fake.owned(), "the write installed the selection first");
        fake.request_paste();
        fake.request_paste();
        assert!(
            eventually(|| fake.served() == 2).await,
            "the owner serves the later paste requests: {}",
            fake.served()
        );
        service.stop();
        assert!(fake.stopped(), "the stop gave the selection up");
        let pumps = fake.pumps();
        fake.request_paste();
        tokio::time::sleep(platform::PUMP_TICK * 3).await;
        assert_eq!(fake.served(), 2, "no request is served after the stop");
        assert_eq!(fake.pumps(), pumps, "the actor thread ended at the stop");
        let events = exchange(&service, vec![ClipMsg::ClipGet { want: Want::Any }]).await;
        assert_eq!(
            events[0],
            Event::Sent(ClipMsg::Error {
                code: "clipboard_busy".to_string()
            })
        );
    }

    /// Concurrent sets get distinct sequence numbers in the order of the
    /// clipboard: the highest number names the item that stays.
    ///
    /// Falsification: answer a write with `state.seq + 1` and keep no
    /// state. Two sets then share a number and the case goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sequence_follows_the_clipboard_order() {
        let fake = Arc::new(MemoryPlatform::new());
        let service = Arc::new(service_over(&fake));
        let mut tasks = Vec::new();
        for n in 0..8u8 {
            let service = Arc::clone(&service);
            tasks.push(tokio::spawn(async move {
                let text = format!("item {n}");
                let events = exchange(&service, set_messages(text.as_bytes())).await;
                match events.first() {
                    Some(Event::Sent(ClipMsg::ClipDone { seq })) => (*seq, text),
                    other => panic!("a done first: {other:?}"),
                }
            }));
        }
        let mut done = Vec::new();
        for task in tasks {
            done.push(task.await.expect("a set task"));
        }
        done.sort();
        let seqs: Vec<u64> = done.iter().map(|(seq, _)| *seq).collect();
        assert_eq!(seqs, (1..=8).collect::<Vec<u64>>(), "one number per set");
        let last = done
            .last()
            .map(|(_, text)| text.clone())
            .unwrap_or_default();
        assert_eq!(
            fake.item().text,
            Some(last.into_bytes()),
            "the last set stays"
        );
        assert_eq!(service.seq(), 8);
    }

    /// `clip_done` follows the installed selection, also when the
    /// platform takes 50 ms for the write.
    ///
    /// Falsification: let `ClipboardService::write` answer without the
    /// answer of the actor. The write still waits, and the ownership
    /// assertion goes RED.
    #[tokio::test]
    async fn done_follows_the_installed_selection() {
        let fake = Arc::new(MemoryPlatform::new());
        fake.delay_writes(Duration::from_millis(50));
        let service = service_over(&fake);
        let events = exchange(&service, set_messages(b"hello")).await;
        assert_eq!(events[0], Event::Sent(ClipMsg::ClipDone { seq: 1 }));
        assert!(fake.owned(), "the selection is installed before the done");
        assert_eq!(fake.writes(), 1);
    }

    /// A flag that a wake-up of the task sets.
    struct WakeFlag(std::sync::atomic::AtomicBool);

    impl std::task::Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    impl WakeFlag {
        /// Wait at most two seconds for a wake-up, and clear the flag.
        fn wait(&self) -> bool {
            let deadline = Instant::now() + Duration::from_secs(2);
            while !self.0.load(Ordering::SeqCst) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            self.0.swap(false, Ordering::SeqCst)
        }
    }

    /// The actor sets the sequence of a write before it wakes the
    /// caller. The test reads `seq()` after the wake-up and before the
    /// caller runs again.
    ///
    /// Falsification: let the actor answer a write with its generation,
    /// and count the sequence in `ClipboardService::write` after the
    /// wake-up. The sequence assertion goes RED.
    #[test]
    fn the_sequence_is_set_before_the_caller_wakes() {
        use std::future::Future;
        let fake = Arc::new(MemoryPlatform::new());
        // The slow write keeps the caller at its wait for the actor.
        fake.delay_writes(Duration::from_millis(50));
        let service = service_over(&fake);
        let (stream, far) = stream();
        let FarEnd {
            to_task,
            mut from_task,
        } = far;
        for msg in set_messages(b"hello") {
            to_task
                .send(Inbound::Body(clip_msg::encode(&msg).expect("encode")))
                .expect("send");
        }
        drop(to_task);
        let flag = Arc::new(WakeFlag(std::sync::atomic::AtomicBool::new(false)));
        let waker = std::task::Waker::from(Arc::clone(&flag));
        let mut cx = std::task::Context::from_waker(&waker);
        let mut serving = std::pin::pin!(service.serve(stream, peer()));
        assert!(
            serving.as_mut().poll(&mut cx).is_pending(),
            "the set waits for the actor"
        );
        assert!(flag.wait(), "the actor answers the write");
        assert_eq!(fake.writes(), 1);
        assert_eq!(service.seq(), 1, "the sequence is set before the wake-up");
        while serving.as_mut().poll(&mut cx).is_pending() {
            assert!(flag.wait(), "the set ends");
        }
        let sent: Vec<Event> = std::iter::from_fn(|| from_task.try_recv().ok())
            .filter(|event| !matches!(event, Event::Credit(_)))
            .collect();
        assert_eq!(
            sent,
            [Event::Sent(ClipMsg::ClipDone { seq: 1 }), Event::Closed]
        );
    }

    /// The stop returns within its bound while the actor is still busy.
    ///
    /// Falsification: join the thread with no bound in
    /// `PlatformActor::stop`. The time assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_stop_is_bounded() {
        let fake = Arc::new(MemoryPlatform::new());
        fake.delay_writes(ACTOR_STOP_WAIT * 2);
        let service = Arc::new(service_over(&fake));
        let setter = Arc::clone(&service);
        let setting = tokio::spawn(async move { exchange(&setter, set_messages(b"slow")).await });
        assert!(
            eventually(|| fake.write_calls() == 1).await,
            "the write runs"
        );
        let start = Instant::now();
        let stopping = Arc::clone(&service);
        tokio::task::spawn_blocking(move || stopping.stop())
            .await
            .expect("the stop");
        let elapsed = start.elapsed();
        assert!(
            elapsed < ACTOR_STOP_WAIT + Duration::from_secs(1),
            "the stop waited {elapsed:?}"
        );
        setting.abort();
    }

    /// Several changes between two requests raise the sequence by their
    /// number. The case makes three local changes before a get, and two
    /// before a set.
    ///
    /// Falsification: let `SeqState::advance` give one change for any
    /// new generation. The second assertion goes RED.
    #[tokio::test]
    async fn every_change_raises_the_sequence() {
        let fake = Arc::new(MemoryPlatform::new());
        let service = service_over(&fake);
        let put = |text: &[u8]| {
            fake.put(Snapshot {
                text: Some(text.to_vec()),
                ..Snapshot::default()
            })
        };
        let get = || vec![ClipMsg::ClipGet { want: Want::Text }];
        let seq_of = |events: Vec<Event>| match events.first() {
            Some(Event::Sent(ClipMsg::ClipItem { seq, .. })) => *seq,
            other => panic!("a header first: {other:?}"),
        };
        put(b"one");
        assert_eq!(seq_of(exchange(&service, get()).await), 1);
        put(b"two");
        put(b"three");
        put(b"four");
        assert_eq!(
            seq_of(exchange(&service, get()).await),
            4,
            "three changes, three sequences"
        );
        put(b"five");
        put(b"six");
        let events = exchange(&service, set_messages(b"seven")).await;
        assert_eq!(
            events[0],
            Event::Sent(ClipMsg::ClipDone { seq: 7 }),
            "two changes and the write"
        );
        assert_eq!(service.seq(), 7);
    }

    /// A new copy with the same content raises the sequence; a second
    /// read of the same selection keeps it.
    ///
    /// Falsification: let `SeqState::observe` keep the sequence when the
    /// generation changes. The second assertion goes RED.
    #[tokio::test]
    async fn same_content_in_a_new_copy_raises_the_sequence() {
        let fake = Arc::new(MemoryPlatform::new());
        let service = service_over(&fake);
        let seq_of = |events: Vec<Event>| match events.first() {
            Some(Event::Sent(ClipMsg::ClipItem { seq, .. })) => *seq,
            other => panic!("a header first: {other:?}"),
        };
        let get = || vec![ClipMsg::ClipGet { want: Want::Text }];
        fake.put(Snapshot {
            text: Some(b"same".to_vec()),
            ..Snapshot::default()
        });
        assert_eq!(seq_of(exchange(&service, get()).await), 1);
        fake.put(Snapshot {
            text: Some(b"same".to_vec()),
            ..Snapshot::default()
        });
        assert_eq!(seq_of(exchange(&service, get()).await), 2, "a new copy");
        assert_eq!(seq_of(exchange(&service, get()).await), 2, "the same copy");
    }

    /// A mark that no trusted record resolves gives the Target origin.
    /// A short ID never lands in `origin.id`.
    ///
    /// Falsification: give `Origin::Controller` with the short ID as the
    /// ID when the records do not resolve the mark. The case goes RED.
    #[tokio::test]
    async fn an_unknown_mark_gives_the_target_origin() {
        let fake = Arc::new(MemoryPlatform::new());
        let service = service_over(&fake);
        fake.put(Snapshot {
            text: Some(b"x".to_vec()),
            origin: Some("zzzzzzzzzzzz".to_string()),
            ..Snapshot::default()
        });
        let events = exchange(&service, vec![ClipMsg::ClipGet { want: Want::Text }]).await;
        let Some(Event::Sent(ClipMsg::ClipItem { origin, .. })) = events.first() else {
            panic!("a header first: {events:?}");
        };
        assert_eq!(*origin, Origin::Target);
    }

    /// A representation that does not hold its type gives the typed
    /// error. This holds also when the other type answers the want.
    ///
    /// Falsification: drop the check loop of `ClipboardService::read`.
    /// The `not_text` assertion goes RED.
    #[tokio::test]
    async fn a_bad_representation_gives_its_error() {
        let fake = Arc::new(MemoryPlatform::new());
        let service = service_over(&fake);
        let error = |code: &str| {
            Event::Sent(ClipMsg::Error {
                code: code.to_string(),
            })
        };
        fake.put(Snapshot {
            text: Some(vec![b'a', 0xff]),
            ..Snapshot::default()
        });
        let events = exchange(&service, vec![ClipMsg::ClipGet { want: Want::Any }]).await;
        assert_eq!(events, [error("not_text"), Event::Closed]);
        fake.put(Snapshot {
            text: Some(b"fine".to_vec()),
            image: Some(b"GIF89a".to_vec()),
            ..Snapshot::default()
        });
        let events = exchange(&service, vec![ClipMsg::ClipGet { want: Want::Text }]).await;
        assert_eq!(events, [error("not_png"), Event::Closed]);
    }

    /// Start a get of one text, and wait until the task sent the end.
    ///
    /// The far end stays open, so the task waits for the close.
    async fn get_to_the_end(
        service: Arc<ClipboardService>,
    ) -> (FarEnd, tokio::task::JoinHandle<()>) {
        let (stream, mut far) = stream();
        far.to_task
            .send(Inbound::Body(
                clip_msg::encode(&ClipMsg::ClipGet { want: Want::Text }).expect("encode"),
            ))
            .expect("send");
        let serving = tokio::spawn(async move { service.serve(stream, peer()).await });
        loop {
            match far.from_task.recv().await {
                Some(Event::Sent(ClipMsg::ClipEnd { .. })) => break,
                Some(_) => {}
                None => panic!("the task ended before the end"),
            }
        }
        (far, serving)
    }

    /// The next event of the task that is no credit, within a bound.
    async fn next_sent(
        from_task: &mut mpsc::UnboundedReceiver<Event>,
        bound: Duration,
    ) -> Option<Event> {
        let wait = async {
            loop {
                match from_task.recv().await {
                    Some(Event::Credit(_)) => {}
                    other => return other,
                }
            }
        };
        tokio::time::timeout(bound, wait).await.ok().flatten()
    }

    /// A text provider for the close cases.
    fn text_service() -> Arc<ClipboardService> {
        let fake = Arc::new(MemoryPlatform::new());
        fake.put(Snapshot {
            text: Some(b"tail".to_vec()),
            ..Snapshot::default()
        });
        Arc::new(service_over(&fake))
    }

    /// After the end of a get, the stream stays open until the
    /// Controller closes it. The messages that wait for credit are then
    /// not lost.
    ///
    /// Falsification: close the stream right after the end in
    /// `serve_get`. The close comes before the far end closes, and the
    /// case goes RED.
    #[tokio::test(start_paused = true)]
    async fn a_get_waits_for_the_controller_close() {
        let (mut far, serving) = get_to_the_end(text_service()).await;
        let early = next_sent(&mut far.from_task, Duration::from_millis(200)).await;
        assert_eq!(early, None, "no close before the Controller closes");
        drop(far.to_task);
        let closed = next_sent(&mut far.from_task, Duration::from_secs(1)).await;
        assert_eq!(closed, Some(Event::Closed));
        serving.await.expect("the task ends");
    }

    /// A slow Controller that gives credit every 25 s keeps the stream
    /// open for 60 s, past [`CLOSE_WAIT`]. The stream closes after its
    /// close.
    ///
    /// Falsification: give the wait one fixed bound of [`CLOSE_WAIT`]
    /// that a credit does not start again. The stream then closes at
    /// 30 s, and the case goes RED.
    #[tokio::test(start_paused = true)]
    async fn a_slow_controller_keeps_the_stream() {
        let (mut far, serving) = get_to_the_end(text_service()).await;
        let start = tokio::time::Instant::now();
        for _ in 0..2 {
            tokio::time::sleep(Duration::from_secs(25)).await;
            far.to_task.send(Inbound::Credit).expect("a credit");
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
        let early = next_sent(&mut far.from_task, Duration::ZERO).await;
        assert_eq!(early, None, "the stream stays open for 60 s of progress");
        drop(far.to_task);
        let closed = next_sent(&mut far.from_task, Duration::from_secs(1)).await;
        assert_eq!(closed, Some(Event::Closed));
        assert!(start.elapsed() >= Duration::from_secs(60));
        serving.await.expect("the task ends");
    }

    /// A stalled Controller that gives no credit and no close loses the
    /// stream after [`CLOSE_WAIT`].
    ///
    /// Falsification: wait for the close with no bound in
    /// `wait_for_close`. No close comes within 40 s, and the case goes
    /// RED.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_controller_loses_the_stream() {
        let (mut far, serving) = get_to_the_end(text_service()).await;
        let start = tokio::time::Instant::now();
        let closed = next_sent(&mut far.from_task, Duration::from_secs(40)).await;
        assert_eq!(closed, Some(Event::Closed), "the wait has its bound");
        let waited = start.elapsed();
        assert!(
            waited >= CLOSE_WAIT && waited < CLOSE_WAIT + Duration::from_secs(1),
            "the stream closed after {waited:?}"
        );
        serving.await.expect("the task ends");
        drop(far.to_task);
    }
}
