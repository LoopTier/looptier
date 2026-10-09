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
use platform::{
    BUSY_PAUSE, BUSY_TRIES, PNG_SIGNATURE, Payload, Platform, PlatformError, Snapshot, retry_busy,
};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, mpsc};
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
    ///
    /// The call must be cancel safe: a dropped call sends nothing. A
    /// watch drops a send that waits for credit at a revoke.
    fn send(&mut self, body: Vec<u8>) -> impl Future<Output = Result<(), StreamGone>> + Send;

    /// Send one message body unless the end state of the stream is set.
    ///
    /// The call first waits for room in the stream, as [`ClipStream::send`]
    /// does. It then hands the body over through [`EndState::hand_over`].
    /// The check of the end state and the hand-over are thus one step.
    /// The answer is false when the end state was set: the body never
    /// leaves. A body that the stream took before counts as sent before
    /// the revoke.
    ///
    /// The call must be cancel safe: a dropped call sends nothing.
    fn send_unless_ended(
        &mut self,
        body: Vec<u8>,
        end: &EndState,
    ) -> impl Future<Output = Result<bool, StreamGone>> + Send;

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

/// Tell whether a Controller still holds its grant.
///
/// The argument is the full Device ID of the Controller. The Service
/// answers from the same store and lock as its revoke. The revoke sets
/// the end state of each stream of the Controller under that lock.
pub type GrantCheck = Arc<dyn Fn(&str) -> bool + Send + Sync>;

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
        /// The end state of the stream that asks for the write.
        end: Arc<EndState>,
        /// The answer: the sequence after the write. The answer is
        /// nothing when the end state stopped the write. No try of the
        /// write then landed. A busy try can come before the stop.
        answer: oneshot::Sender<WriteAnswer>,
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
                end,
                answer,
            }) => {
                // Each try of the platform write runs inside a hand-over
                // of its stream. A revoke thus removes the grant before a
                // try starts or after it ended. A set state stops the
                // write. A pending revoke lets no further try start, so
                // it waits for one try at most.
                let written = end
                    .write_in_tries(|| platform.write(&payload, &origin))
                    .map(|written| written.map(|generation| state.record_write(generation)));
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
    /// A watch skips a busy change with an unknown code.
    SkipCode,
    /// The header of a watch item lists its types in the reverse order,
    /// and the runs follow that order.
    ReversedHeader,
}

/// The skip code that [`AnswerFault::SkipCode`] sends (test hook).
#[cfg(any(test, feature = "test-util"))]
pub const FAULT_SKIP_CODE: &str = "clipboard_jammed";

/// The longest stop of a held step (test hook).
#[cfg(any(test, feature = "test-util"))]
pub const HOLD_BOUND: Duration = Duration::from_secs(30);

/// One stop of a step of the provider (test hook).
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug)]
struct HoldPoint {
    /// Set when the step reached the stop.
    reached: std::sync::atomic::AtomicBool,
    /// Set when the test released the stop.
    released: watch::Sender<bool>,
}

#[cfg(any(test, feature = "test-util"))]
impl Default for HoldPoint {
    fn default() -> Self {
        Self {
            reached: std::sync::atomic::AtomicBool::new(false),
            released: watch::Sender::new(false),
        }
    }
}

#[cfg(any(test, feature = "test-util"))]
impl HoldPoint {
    /// Mark the stop as reached, then wait for the release or the bound.
    async fn reach_and_wait(&self) {
        let mut released = self.released.subscribe();
        self.reached.store(true, Ordering::SeqCst);
        let _ = tokio::time::timeout(HOLD_BOUND, released.wait_for(|released| *released)).await;
    }

    /// Mark the stop as reached, then block the thread until the release
    /// or the bound.
    ///
    /// The step runs in a call that cannot yield, so the wait blocks. On
    /// a worker thread of a runtime, the wait first gives the other tasks
    /// of that worker to another thread. A task that the step woke
    /// therefore runs during the wait. The runtime must then have more
    /// than one thread.
    fn reach_and_block(&self) {
        self.reached.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + HOLD_BOUND;
        tokio::task::block_in_place(|| {
            while !*self.released.borrow() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
        });
    }
}

/// The place in a hand-over where a test stops the stream (test hook).
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandOverStop {
    /// Before the check of the end state. The lock of the state is free.
    BeforeTheCheck,
    /// After the check, under the lock of the end state.
    UnderTheLock,
}

/// One armed stop of the hand-overs of one stream (test hook).
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug)]
struct ArmedHandOver {
    /// The number of hand-overs that go on before the stop.
    passed: usize,
    /// The place of the stop in the hand-over.
    step: HandOverStop,
    /// The stop.
    point: Arc<HoldPoint>,
}

/// The stop of one hand-over, when a test armed it (test hook).
#[cfg(any(test, feature = "test-util"))]
struct HandOverStopAt(Option<(HandOverStop, Arc<HoldPoint>)>);

#[cfg(any(test, feature = "test-util"))]
impl HandOverStopAt {
    /// Block the thread when `step` is the place of the stop.
    fn wait_at(&self, step: HandOverStop) {
        if let Some((at, point)) = &self.0
            && *at == step
        {
            point.reach_and_block();
        }
    }
}

/// A hold on one step of the provider (test hook).
///
/// The step stops until the release. A drop of the hold releases the
/// step.
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug)]
pub struct WatchHold {
    /// The stop that the step waits at.
    point: Arc<HoldPoint>,
}

#[cfg(any(test, feature = "test-util"))]
impl WatchHold {
    /// Return true when the step waits at the hold.
    pub fn is_reached(&self) -> bool {
        self.point.reached.load(Ordering::SeqCst)
    }

    /// Let the step go on.
    pub fn release(self) {
        self.point.released.send_replace(true);
    }
}

#[cfg(any(test, feature = "test-util"))]
impl Drop for WatchHold {
    fn drop(&mut self) {
        self.point.released.send_replace(true);
    }
}

/// The end state of one clipboard stream.
///
/// A revoke holds the lock of the state while it removes the grant (see
/// [`ClipboardService::end_streams_with_removal`]). It sets the state
/// after the removal and before it releases the lock. Each outbound
/// message of the stream goes through [`EndState::hand_over`]. So does
/// each try of the platform write of a set. The check of the state and the
/// hand-over take the same lock. A message or a write thus comes fully
/// before the removal, or it never comes.
#[derive(Debug)]
pub struct EndState {
    /// True after a revoke. The lock also covers each hand-over.
    ended: Mutex<bool>,
    /// The mark of a revoke that waits for the lock of the state. A try
    /// of a platform write does not start while it stands.
    gate: RetryGate,
    /// The wake of the waits of the stream task. The task drops its
    /// receiver when its stream closed.
    signal: watch::Sender<bool>,
    /// The armed stop of a hand-over of this stream (test hook).
    #[cfg(any(test, feature = "test-util"))]
    hold: Mutex<Option<ArmedHandOver>>,
}

impl EndState {
    /// A state that is not set.
    fn new() -> Self {
        Self {
            ended: Mutex::new(false),
            gate: RetryGate::default(),
            signal: watch::Sender::new(false),
            #[cfg(any(test, feature = "test-util"))]
            hold: Mutex::new(None),
        }
    }

    /// Run `hand_over` unless the state is set.
    ///
    /// The check and the call run under one lock. A revoke that sets the
    /// state therefore comes fully before or fully after the call. The
    /// revoke removes the grant under the same lock. The call thus also
    /// comes fully before or fully after the removal. The answer is
    /// nothing when the state was set.
    ///
    /// `hand_over` runs under the lock of the state, and a revoke waits
    /// for it. It must end soon. It must not wait for a stream task. It
    /// must take no lock that the removal of a revoke takes. The
    /// stream adapter only puts a message in a reserved place. The actor
    /// only makes one try of a platform write.
    pub fn hand_over<R>(&self, hand_over: impl FnOnce() -> R) -> Option<R> {
        #[cfg(any(test, feature = "test-util"))]
        let stop = self.next_stop_for_test();
        #[cfg(any(test, feature = "test-util"))]
        stop.wait_at(HandOverStop::BeforeTheCheck);
        let ended = self.lock();
        if *ended {
            return None;
        }
        #[cfg(any(test, feature = "test-util"))]
        stop.wait_at(HandOverStop::UnderTheLock);
        Some(hand_over())
    }

    /// Return true after a revoke set the state.
    pub fn is_set(&self) -> bool {
        *self.lock()
    }

    /// Run the tries of one platform write, each in its own hand-over.
    ///
    /// The call makes at most [`BUSY_TRIES`] tries while the platform
    /// answers busy, with [`BUSY_PAUSE`] between two of them. Between two
    /// tries it holds no lock of the state. Each try starts under the lock
    /// with a read of the retry gate. A try whose read finds the mark of a
    /// revoke does not start and does not count. The call then releases
    /// the lock and waits until the revoke clears the mark. It then goes
    /// on with the remaining tries. A revoke that removed the grant set
    /// the state first, so the next hand-over stops the write.
    ///
    /// The answer is nothing when the state stopped the write. Else it is
    /// the answer of the last try.
    fn write_in_tries<T>(
        &self,
        mut write: impl FnMut() -> Result<T, PlatformError>,
    ) -> Option<Result<T, PlatformError>> {
        let mut tries = 0;
        loop {
            let tried = self.hand_over(|| (!self.gate.is_marked()).then(&mut write))?;
            let Some(answer) = tried else {
                self.gate.wait_for_clear();
                continue;
            };
            tries += 1;
            match answer {
                Err(PlatformError::Busy) if tries < BUSY_TRIES => std::thread::sleep(BUSY_PAUSE),
                answer => return Some(answer),
            }
        }
    }

    /// Take the lock of the state. A poisoned lock still holds the state.
    fn lock(&self) -> MutexGuard<'_, bool> {
        self.ended.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Set the state and wake the waits of the stream task.
    fn set(&self) {
        let mut ended = self.lock();
        self.set_locked(&mut ended);
    }

    /// Set the state under its held lock, and wake the waits of the
    /// stream task.
    fn set_locked(&self, ended: &mut MutexGuard<'_, bool>) {
        **ended = true;
        self.signal.send_replace(true);
    }
}

#[cfg(any(test, feature = "test-util"))]
impl EndState {
    /// A state that is not set, outside a provider (test hook).
    pub fn unset_for_test() -> Self {
        Self::new()
    }

    /// Set the state and wake the waits, as a revoke does (test hook).
    pub fn set_for_test(&self) {
        self.set();
    }

    /// Count one hand-over against the armed stop, and give the stop
    /// when this hand-over is the one to hold.
    fn next_stop_for_test(&self) -> HandOverStopAt {
        let mut armed = self.hold.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(hold) = armed.as_mut() else {
            return HandOverStopAt(None);
        };
        if hold.passed > 0 {
            hold.passed -= 1;
            return HandOverStopAt(None);
        }
        HandOverStopAt(armed.take().map(|hold| (hold.step, hold.point)))
    }
}

/// The handshake between the tries of one platform write and a revoke.
///
/// A revoke marks the gate before it waits for the lock of the end
/// state. It clears the mark after its removal, before it releases the
/// stream list. A try of a write reads the gate under the lock of the
/// end state, just before the platform call. The mark and the read take
/// the one lock of the gate. So a try starts fully before the mark, and
/// the revoke waits for that one try. Or the try sees the mark and does
/// not start. The write then waits for the clear and goes on.
#[derive(Debug, Default)]
struct RetryGate {
    /// True from the mark of a revoke to its clear.
    marked: Mutex<bool>,
    /// The wake of a write that waits for the clear.
    cleared: Condvar,
}

impl RetryGate {
    /// Take the lock of the gate. A poisoned lock still holds the mark.
    fn lock(&self) -> MutexGuard<'_, bool> {
        self.marked.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Set the mark of a revoke.
    fn mark(&self) {
        *self.lock() = true;
    }

    /// Clear the mark and wake a write that waits for it.
    fn clear(&self) {
        *self.lock() = false;
        self.cleared.notify_all();
    }

    /// Return true while the mark of a revoke stands.
    fn is_marked(&self) -> bool {
        *self.lock()
    }

    /// Wait until no mark stands.
    ///
    /// The revoke that set the mark clears it also at a panic of its
    /// removal (see [`PendingMark`]). The wait holds no lock of the end
    /// state.
    fn wait_for_clear(&self) {
        let marked = self.lock();
        let _clear = self
            .cleared
            .wait_while(marked, |marked| *marked)
            .unwrap_or_else(PoisonError::into_inner);
    }
}

/// The mark of a revoke on the retry gates of the end states that it
/// waits for.
///
/// The build sets each mark. The drop clears each mark, also at a panic
/// of the removal.
struct PendingMark<'a>(&'a [&'a EndState]);

impl<'a> PendingMark<'a> {
    /// Mark the gate of each end state.
    fn set(ends: &'a [&'a EndState]) -> Self {
        for end in ends {
            end.gate.mark();
        }
        Self(ends)
    }
}

impl Drop for PendingMark<'_> {
    fn drop(&mut self) {
        for end in self.0 {
            end.gate.clear();
        }
    }
}

/// The end of one stream, as its task holds it.
struct Ending {
    /// The end state that a revoke sets.
    state: Arc<EndState>,
    /// The wake of the waits of the task.
    signal: watch::Receiver<bool>,
}

impl Ending {
    /// The end of a new stream.
    fn new() -> Self {
        let state = Arc::new(EndState::new());
        let signal = state.signal.subscribe();
        Self { state, signal }
    }
}

/// One running stream, so a revoke can end it.
#[derive(Debug)]
struct StreamEntry {
    /// The number of the stream in the list.
    id: u64,
    /// The full Device ID of the Controller of the stream.
    peer: String,
    /// The end state of the stream.
    end: Arc<EndState>,
}

/// The place of one stream in the list of the provider.
///
/// The drop takes the stream out of the list.
struct StreamSlot<'a> {
    /// The list of the provider.
    list: &'a Mutex<Vec<StreamEntry>>,
    /// The number of the stream.
    id: u64,
}

impl Drop for StreamSlot<'_> {
    fn drop(&mut self) {
        let mut list = self.list.lock().unwrap_or_else(PoisonError::into_inner);
        list.retain(|entry| entry.id != self.id);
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
    /// The grant check of each stream.
    granted: GrantCheck,
    /// The running streams.
    streams: Mutex<Vec<StreamEntry>>,
    /// The number of the next stream.
    next_stream: AtomicU64,
    /// The fault of the answers (test hook).
    #[cfg(any(test, feature = "test-util"))]
    fault: Mutex<AnswerFault>,
    /// The armed stop of the next stream before its registration (test
    /// hook).
    #[cfg(any(test, feature = "test-util"))]
    registration_hold: Mutex<Option<Arc<HoldPoint>>>,
    /// The armed stop of a hand-over of the next stream (test hook).
    #[cfg(any(test, feature = "test-util"))]
    hand_over_hold: Mutex<Option<ArmedHandOver>>,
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
            granted: Arc::new(|_| false),
            streams: Mutex::new(Vec::new()),
            next_stream: AtomicU64::new(0),
            #[cfg(any(test, feature = "test-util"))]
            fault: Mutex::new(AnswerFault::None),
            #[cfg(any(test, feature = "test-util"))]
            registration_hold: Mutex::new(None),
            #[cfg(any(test, feature = "test-util"))]
            hand_over_hold: Mutex::new(None),
        })
    }

    /// Give the provider the grant check of its Service.
    ///
    /// A new stream registers first and then asks the check before it
    /// reads or writes the clipboard. A stream of a Controller with no
    /// grant ends at once with [`clip_msg::END_GRANT_REVOKED`]. Without a
    /// call no Controller holds a grant: the check fails closed.
    pub fn with_grant_check(mut self, granted: GrantCheck) -> Self {
        self.granted = granted;
        self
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

    /// Stop the next stream after its first request and before its
    /// registration (test hook).
    ///
    /// The stream waits until the release of the hold, or until
    /// [`HOLD_BOUND`] passes.
    #[cfg(any(test, feature = "test-util"))]
    pub fn hold_next_registration_for_test(&self) -> WatchHold {
        let point = Arc::new(HoldPoint::default());
        if let Ok(mut armed) = self.registration_hold.lock() {
            *armed = Some(Arc::clone(&point));
        }
        WatchHold { point }
    }

    /// Stop one hand-over of the next stream that registers (test hook).
    ///
    /// The first `passed` hand-overs of that stream go on. The next one
    /// stops at `step` until the release of the hold, or until
    /// [`HOLD_BOUND`] passes. The stop blocks the thread of the
    /// hand-over. That is a worker thread of a stream task, or the actor
    /// thread at a write.
    #[cfg(any(test, feature = "test-util"))]
    pub fn hold_hand_over_for_test(&self, passed: usize, step: HandOverStop) -> WatchHold {
        let point = Arc::new(HoldPoint::default());
        if let Ok(mut armed) = self.hand_over_hold.lock() {
            *armed = Some(ArmedHandOver {
                passed,
                step,
                point: Arc::clone(&point),
            });
        }
        WatchHold { point }
    }

    /// Give the armed stop of a hand-over to a new stream (test hook).
    #[cfg(any(test, feature = "test-util"))]
    fn arm_hand_over(&self, end: &EndState) {
        let armed = self
            .hand_over_hold
            .lock()
            .ok()
            .and_then(|mut armed| armed.take());
        if let Some(armed) = armed {
            *end.hold.lock().unwrap_or_else(PoisonError::into_inner) = Some(armed);
        }
    }

    /// Wait at the armed stop before a registration (test hook).
    #[cfg(any(test, feature = "test-util"))]
    async fn registration_pause(&self) {
        let armed = self
            .registration_hold
            .lock()
            .ok()
            .and_then(|mut armed| armed.take());
        if let Some(point) = armed {
            point.reach_and_wait().await;
        }
    }

    /// No stop outside the tests.
    #[cfg(not(any(test, feature = "test-util")))]
    async fn registration_pause(&self) {}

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
        let fault = self.fault.lock().map(|fault| *fault).unwrap_or_default();
        if fault == AnswerFault::HeaderSize {
            for entry in &mut types {
                entry.size = entry.size.saturating_add(1);
            }
        }
        if fault == AnswerFault::ReversedHeader {
            types.reverse();
        }
        types
    }

    /// The types that a watch item sends, in order, with the fault of a
    /// test.
    #[cfg(any(test, feature = "test-util"))]
    fn watch_kinds(&self, snapshot: &Snapshot) -> Vec<ItemType> {
        self.header_types(snapshot)
            .iter()
            .map(|entry| entry.kind)
            .collect()
    }

    /// The types that a watch item sends: the text first, then the
    /// image.
    #[cfg(not(any(test, feature = "test-util")))]
    fn watch_kinds(&self, snapshot: &Snapshot) -> Vec<ItemType> {
        types_of(snapshot).iter().map(|entry| entry.kind).collect()
    }

    /// The code of a skip, with the fault of a test.
    #[cfg(any(test, feature = "test-util"))]
    fn skip_code(&self, code: &str) -> String {
        if self
            .fault
            .lock()
            .is_ok_and(|fault| *fault == AnswerFault::SkipCode)
        {
            return FAULT_SKIP_CODE.to_string();
        }
        code.to_string()
    }

    /// The code of a skip: no fault outside the tests.
    #[cfg(not(any(test, feature = "test-util")))]
    fn skip_code(&self, code: &str) -> String {
        code.to_string()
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

    /// Remove the grant of one Controller and end each of its streams in
    /// one step.
    ///
    /// The Service calls this at a revoke, with no lock of the trust
    /// store. The call takes the stream list lock and the lock of each
    /// end state of the Controller. This is the wait for a running
    /// hand-over, such as one try of a platform write. The call then runs `remove`
    /// while it holds all of them. `remove` takes the trust store lock
    /// itself. A hand-over of such a stream thus comes fully before the
    /// removal, or it never comes. This covers each message and each
    /// platform write.
    ///
    /// Before the wait, the call marks the retry gate of each end state of
    /// the Controller. A platform write under such a state starts no
    /// further try, so the wait covers one try at most. The call clears
    /// the mark after the removal and the release of the end state locks,
    /// also at a panic. A write that stopped at the mark then goes on
    /// with its remaining tries, unless the removal set its state.
    ///
    /// After a removal that gives true, the call sets each end state and
    /// wakes its stream task. It then releases the locks. A removal that
    /// fails or gives false ends no stream. The answer is the answer of
    /// `remove`.
    ///
    /// Each ended stream then sends [`clip_msg::END_GRANT_REVOKED`] and
    /// waits for the close of the Controller.
    ///
    /// Lock order: the stream list lock, then the lock of each end state
    /// in list order. The locks of `remove` come last. No holder of an end
    /// state lock takes another lock of this order. Only this call holds
    /// more than one end state lock. The caller holds no lock that a
    /// hand-over or a grant check waits for. The gate lock of each end
    /// state is a leaf: no holder takes another lock under it. A
    /// hand-over takes it under the end state lock. This call takes it
    /// under the stream list lock.
    ///
    /// A stream that registers after this call asks the grant check. It
    /// finds no grant and ends itself.
    pub fn end_streams_with_removal<E>(
        &self,
        peer_id: &str,
        remove: impl FnOnce() -> Result<bool, E>,
    ) -> Result<bool, E> {
        // A poisoned list still holds whole entries. The revoke must
        // reach each of them, so the lock never fails here.
        let list = self.streams.lock().unwrap_or_else(PoisonError::into_inner);
        let ends: Vec<&EndState> = list
            .iter()
            .filter(|entry| entry.peer == peer_id)
            .map(|entry| &*entry.end)
            .collect();
        // The mark comes before the wait for the locks of the states. The
        // guard drops after those locks and before the list lock, also at
        // a panic. A write after a failed removal thus goes on with its
        // tries. A later revoke cannot set its mark before this clear.
        let _pending = PendingMark::set(&ends);
        let mut held: Vec<(&EndState, MutexGuard<'_, bool>)> =
            ends.iter().map(|end| (*end, end.lock())).collect();
        if !remove()? {
            return Ok(false);
        }
        for (end, ended) in &mut held {
            end.set_locked(ended);
        }
        Ok(true)
    }

    /// Set the end state of every stream of one Controller.
    ///
    /// The call removes no grant. A revoke calls
    /// [`ClipboardService::end_streams_with_removal`] instead, so the
    /// removal and the end are one step. After this call no stream of
    /// the Controller hands over a message or a write. Each stream then
    /// sends [`clip_msg::END_GRANT_REVOKED`] and waits for the close of
    /// the Controller. The answer is the number of streams that the call
    /// ended.
    ///
    /// Lock order: the stream list lock, then the lock of each end state.
    pub fn end_streams_of(&self, peer_id: &str) -> usize {
        // A poisoned list still holds whole entries. The revoke must
        // reach each of them, so the lock never fails here.
        let list = self.streams.lock().unwrap_or_else(PoisonError::into_inner);
        let mut ended = 0;
        for entry in list.iter().filter(|entry| entry.peer == peer_id) {
            entry.end.set();
            ended += 1;
        }
        ended
    }

    /// Wait for the closes of the ended streams of one Controller.
    ///
    /// The Service calls this after
    /// [`ClipboardService::end_streams_with_removal`], outside the trust
    /// store lock. The wait ends after `bound`. The answer is the number
    /// of ended streams in the list at the call whose task closed within
    /// `bound`. A stream that closed before the call is not in the list,
    /// and it does not count.
    pub async fn wait_for_stream_ends(&self, peer_id: &str, bound: Duration) -> usize {
        // A poisoned list still holds whole entries, as in the end of
        // the streams.
        let ends: Vec<Arc<EndState>> = self
            .streams
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|entry| entry.peer == peer_id && entry.end.is_set())
            .map(|entry| Arc::clone(&entry.end))
            .collect();
        let closed = async {
            for end in &ends {
                end.signal.closed().await;
            }
        };
        let _ = tokio::time::timeout(bound, closed).await;
        ends.iter().filter(|end| end.signal.is_closed()).count()
    }

    /// Put one stream of a Controller in the list.
    ///
    /// The answer holds the place in the list and the end of the stream.
    fn register_stream(&self, peer: &Peer) -> (StreamSlot<'_>, Ending) {
        let id = self.next_stream.fetch_add(1, Ordering::SeqCst);
        let ending = Ending::new();
        #[cfg(any(test, feature = "test-util"))]
        self.arm_hand_over(&ending.state);
        self.streams
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(StreamEntry {
                id,
                peer: peer.id.clone(),
                end: Arc::clone(&ending.state),
            });
        let slot = StreamSlot {
            list: &self.streams,
            id,
        };
        (slot, ending)
    }

    /// Serve one admitted stream of one Controller.
    ///
    /// The first message is a request. Any other first message, and a
    /// body that does not decode, is a protocol violation: the Session
    /// closes. The stream closes at the end of the exchange.
    ///
    /// Every stream registers after its request, so a revoke can end it.
    /// The order against a revoke: the stream registers first. It then
    /// asks the grant check before it reads or writes the clipboard. The
    /// revoke holds the stream list while it removes the grant and sets
    /// the end state of every registered stream. A registration waits for
    /// the list. The revoke thus ends the stream, or the check finds no
    /// grant.
    ///
    /// Run the future to its end. A drop of the future removes the stream
    /// from the list. The write of a set that waits in the queue of the
    /// actor then stays in the queue. A later revoke does not find that
    /// write, so it can land after the removal.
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
        self.registration_pause().await;
        let (_slot, mut ending) = self.register_stream(&peer);
        let served = match request {
            ClipMsg::ClipGet { want } => {
                self.serve_get(&mut stream, &peer, want, &mut ending).await
            }
            ClipMsg::ClipSet { kind, size } => {
                self.serve_set(&mut stream, &peer, kind, size, &mut ending)
                    .await
            }
            ClipMsg::ClipWatch { include_concealed } => {
                self.serve_watch(&mut stream, &peer, include_concealed, &mut ending)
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
    /// The grant check comes before the read. The stream closes after
    /// the close of the Controller, so no message that waits for credit
    /// is lost.
    async fn serve_get<S: ClipStream>(
        &self,
        stream: &mut S,
        peer: &Peer,
        want: Want,
        ending: &mut Ending,
    ) -> Result<(), StreamGone> {
        if !(self.granted)(&peer.id) || ending.state.is_set() {
            return end_revoked(stream).await;
        }
        let Counted { snapshot, seq } = match self.read().await {
            Ok(counted) => counted,
            Err(code) => return final_error(stream, code, ending).await,
        };
        let kind = match choose(&snapshot, want) {
            Ok(kind) => kind,
            Err(code) => return final_error(stream, code, ending).await,
        };
        if self
            .send_item(stream, &snapshot, seq, &[kind], ending)
            .await?
            == Sent::Ended
        {
            return end_revoked(stream).await;
        }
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
        ending: &mut Ending,
    ) -> Result<(), StreamGone> {
        let mut changes = self.changes.subscribe();
        let mut last = None;
        loop {
            // The grant check and the end state come before every read.
            // The check comes first: a revoke during the check then shows
            // in the end state.
            if !(self.granted)(&peer.id) || ending.state.is_set() {
                return end_revoked(stream).await;
            }
            changes.borrow_and_update();
            match self.watch_read(&mut ending.signal).await {
                WatchRead::Item(Counted { snapshot, seq })
                    if last != Some(seq) && !snapshot.is_empty() =>
                {
                    last = Some(seq);
                    let hidden = (snapshot.concealed || snapshot.transient) && !include_concealed;
                    let kinds: Vec<ItemType> = if hidden {
                        Vec::new()
                    } else {
                        self.watch_kinds(&snapshot)
                    };
                    let sent = self
                        .send_item(stream, &snapshot, seq, &kinds, ending)
                        .await?;
                    if sent == Sent::Ended {
                        return end_revoked(stream).await;
                    }
                }
                WatchRead::Item(_) => {}
                WatchRead::Failed(code) if watch_skips(code) => {}
                WatchRead::Failed(code) if code == lptr_ipc::ERR_CLIPBOARD_BUSY => {
                    let skip = ClipMsg::ClipSkip {
                        code: self.skip_code(code),
                    };
                    if send_part(stream, &skip, ending).await? == Sent::Ended {
                        return end_revoked(stream).await;
                    }
                }
                WatchRead::Failed(code) => return final_error(stream, code, ending).await,
                WatchRead::Revoked => return end_revoked(stream).await,
            }
            match next_change(stream, &mut changes, &mut ending.signal).await? {
                Next::Change => {}
                Next::Closed => return Ok(()),
                Next::Gone => {
                    return final_error(stream, lptr_ipc::ERR_CLIPBOARD_BUSY, ending).await;
                }
                Next::Revoked => return end_revoked(stream).await,
            }
        }
    }

    /// Read the item of one change of a watch.
    ///
    /// A busy read gets [`WATCH_BUSY_RETRIES`] more reads, each after
    /// [`WATCH_BUSY_PAUSE`]. A revoke ends the pauses. The end signal
    /// wins over a pause that ends at the same time.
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
                biased;
                () = revoked(ended) => return WatchRead::Revoked,
                () = tokio::time::sleep(WATCH_BUSY_PAUSE) => {}
            }
        }
    }

    /// Send one item: the header, then the chunks and the end of each
    /// type in `kinds`, in that order.
    ///
    /// With no type the header goes alone: the item of a watch that the
    /// Controller does not show.
    ///
    /// A revoke stops the item before its next message, also while a
    /// send waits for credit. The answer then is [`Sent::Ended`].
    async fn send_item<S: ClipStream>(
        &self,
        stream: &mut S,
        snapshot: &Snapshot,
        seq: u64,
        kinds: &[ItemType],
        ending: &mut Ending,
    ) -> Result<Sent, StreamGone> {
        let header = ClipMsg::ClipItem {
            seq,
            origin: self.origin_of(snapshot),
            types: self.header_types(snapshot),
            concealed: snapshot.concealed,
            transient: snapshot.transient,
        };
        if send_part(stream, &header, ending).await? == Sent::Ended {
            return Ok(Sent::Ended);
        }
        for &kind in kinds {
            let (kind, spoiled) = self.with_fault(snapshot, kind);
            let data = snapshot.data(kind).unwrap_or_default();
            for part in self.sent_bytes(data).chunks(CHUNK_LIMIT) {
                let chunk = ClipMsg::Chunk {
                    data: part.to_vec(),
                };
                if send_part(stream, &chunk, ending).await? == Sent::Ended {
                    return Ok(Sent::Ended);
                }
            }
            let end = ClipMsg::ClipEnd {
                kind: Some(kind),
                size: Some(len_u64(data.len())),
                sha256: spoiled.unwrap_or_else(|| Sha256::digest(data).to_vec()),
            };
            if send_part(stream, &end, ending).await? == Sent::Ended {
                return Ok(Sent::Ended);
            }
        }
        Ok(Sent::Whole)
    }

    /// Take one `clip_set`: the chunks, the end, the write, and the answer.
    ///
    /// A chunk past the declared size is a protocol violation. So is a
    /// size that the end does not meet, and any other message.
    ///
    /// The grant check comes before the write. The actor runs the
    /// platform write through the end state, so a revoke stops a write
    /// that has not started. A revoke during the upload ends the stream
    /// at once. The rest of the upload is then taken and dropped.
    async fn serve_set<S: ClipStream>(
        &self,
        stream: &mut S,
        peer: &Peer,
        kind: ItemType,
        size: u64,
        ending: &mut Ending,
    ) -> Result<(), StreamGone> {
        let reserve = usize::try_from(size.min(MAX_RESERVE)).unwrap_or(0);
        let mut data = Vec::with_capacity(reserve);
        let sha256 = loop {
            let body = tokio::select! {
                biased;
                () = revoked(&mut ending.signal) => return end_revoked_upload(stream).await,
                body = stream.recv() => body,
            };
            let Some(body) = body else {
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
            return final_error(stream, lptr_ipc::ERR_HASH_MISMATCH, ending).await;
        }
        if let Err(code) = check_payload(kind, &data) {
            return final_error(stream, code, ending).await;
        }
        if !(self.granted)(&peer.id) {
            return end_revoked(stream).await;
        }
        let written = self
            .write_unless_ended(Payload { kind, data }, &peer.short_id, ending)
            .await;
        match written {
            None => end_revoked(stream).await,
            Some(Ok(seq)) => match send_part(stream, &ClipMsg::ClipDone { seq }, ending).await? {
                Sent::Whole => Ok(()),
                Sent::Ended => end_revoked(stream).await,
            },
            Some(Err(code)) => final_error(stream, code, ending).await,
        }
    }

    /// Install one item through the actor and give its sequence.
    ///
    /// `origin` is the short ID of the writer: the value of the origin
    /// mark.
    #[cfg(test)]
    async fn write(&self, payload: Payload, origin: &str) -> Result<u64, &'static str> {
        let (command, answered) = write_command(payload, origin, Arc::new(EndState::new()));
        if !self.actor.send(command) {
            return Err(lptr_ipc::ERR_CLIPBOARD_BUSY);
        }
        written(answered)
            .await
            .unwrap_or(Err(lptr_ipc::ERR_CLIPBOARD_BUSY))
    }

    /// Install one item through the actor unless the end state is set.
    ///
    /// The actor runs the platform write through [`EndState::hand_over`].
    /// A revoke thus comes fully before the write or fully after it. The
    /// answer is nothing when the state was set before the write: the
    /// write never lands. The answer is also nothing when the end signal
    /// comes during the wait for the actor. Else it is the sequence after
    /// the write, or the code of the failed write.
    async fn write_unless_ended(
        &self,
        payload: Payload,
        origin: &str,
        ending: &mut Ending,
    ) -> Option<Result<u64, &'static str>> {
        let (command, answered) = write_command(payload, origin, Arc::clone(&ending.state));
        if !self.actor.send(command) {
            return Some(Err(lptr_ipc::ERR_CLIPBOARD_BUSY));
        }
        // The end signal comes only after the removal. A write that
        // landed then landed before the removal.
        tokio::select! {
            biased;
            () = revoked(&mut ending.signal) => None,
            written = written(answered) => written,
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

/// The answer of the actor to one write.
type WriteAnswer = Option<Result<u64, PlatformError>>;

/// The write command of one item and the wait for its answer.
///
/// The actor runs the write under `end`.
fn write_command(
    payload: Payload,
    origin: &str,
    end: Arc<EndState>,
) -> (Command, oneshot::Receiver<WriteAnswer>) {
    let (answer, answered) = oneshot::channel();
    let command = Command::Write {
        payload,
        origin: origin.to_string(),
        end,
        answer,
    };
    (command, answered)
}

/// The answer of the actor to one write: the sequence after it.
///
/// The answer is nothing when the end state stopped the write.
async fn written(answered: oneshot::Receiver<WriteAnswer>) -> Option<Result<u64, &'static str>> {
    match answered.await {
        Ok(written) => written.map(|written| written.map_err(|error| error.code())),
        Err(_) => Some(Err(lptr_ipc::ERR_CLIPBOARD_BUSY)),
    }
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
    /// The actor is gone: no change comes again.
    Gone,
    /// A revoke of the grant ended the watch.
    Revoked,
}

/// How the send of an item ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sent {
    /// Every message of the item went out.
    Whole,
    /// A revoke stopped the item.
    Ended,
}

/// Send one message of a stream, unless a revoke ended the stream.
///
/// The end signal ends a send that waits for credit. The send of
/// [`ClipStream`] is cancel safe, so the dropped send sends nothing. A
/// revoke can also land after the wait and before the hand-over. The
/// hand-over then checks the end state under its lock, and the message
/// never leaves.
async fn send_part<S: ClipStream>(
    stream: &mut S,
    msg: &ClipMsg,
    ending: &mut Ending,
) -> Result<Sent, StreamGone> {
    let body = clip_msg::encode(msg).map_err(|_| StreamGone)?;
    let Ending { state, signal } = ending;
    tokio::select! {
        biased;
        () = revoked(signal) => Ok(Sent::Ended),
        taken = stream.send_unless_ended(body, state) => {
            taken.map(|taken| if taken { Sent::Whole } else { Sent::Ended })
        }
    }
}

/// Send one error code as the last message of an exchange.
///
/// A revoke that ended the stream sends its end code instead.
async fn final_error<S: ClipStream>(
    stream: &mut S,
    code: &str,
    ending: &mut Ending,
) -> Result<(), StreamGone> {
    let error = ClipMsg::Error {
        code: code.to_string(),
    };
    match send_part(stream, &error, ending).await? {
        Sent::Whole => Ok(()),
        Sent::Ended => end_revoked(stream).await,
    }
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
        // The end signal wins every race: a revoke never yields to a
        // change that is ready at the same time.
        tokio::select! {
            biased;
            () = revoked(ended) => return Ok(Next::Revoked),
            changed = changes.changed() => {
                return Ok(match changed {
                    Ok(()) => Next::Change,
                    Err(_) => Next::Gone,
                });
            }
            event = stream.next_event() => match event {
                Inbound::Credit => {}
                Inbound::Body(_) => return violation(stream).await.map(|()| Next::Closed),
                Inbound::Closed => return Ok(Next::Closed),
            },
        }
    }
}

/// Wait until a revoke ends the stream.
///
/// The end signal lives as long as the stream, so a closed signal never
/// ends the wait.
async fn revoked(ended: &mut watch::Receiver<bool>) {
    if ended.wait_for(|ended| *ended).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// End a stream at a revoke of the grant of its Controller.
///
/// The end code goes out first. The end code can wait for credit, and a
/// close drops a message that waits. The task therefore waits for the
/// close of the Controller, as a get does. The stream then closes. The
/// end of the stream drops the end signal, so the revoke goes on.
async fn end_revoked<S: ClipStream>(stream: &mut S) -> Result<(), StreamGone> {
    send_error(stream, clip_msg::END_GRANT_REVOKED).await?;
    wait_for_close(stream).await
}

/// End a set at a revoke during its upload.
///
/// The end code goes out first. The Controller can still send the rest
/// of its upload. The task takes those bodies, gives their credit back,
/// and drops them. The wait ends at the close of the Controller, or
/// after [`CLOSE_WAIT`] with no event.
async fn end_revoked_upload<S: ClipStream>(stream: &mut S) -> Result<(), StreamGone> {
    send_error(stream, clip_msg::END_GRANT_REVOKED).await?;
    loop {
        match tokio::time::timeout(CLOSE_WAIT, stream.next_event()).await {
            Ok(Inbound::Body(body)) => stream.grant_credit(credit_of(&body)).await,
            Ok(Inbound::Credit) => {}
            Ok(Inbound::Closed) | Err(_) => return Ok(()),
        }
    }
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
        async fn send_unless_ended(
            &mut self,
            body: Vec<u8>,
            end: &EndState,
        ) -> Result<bool, StreamGone> {
            let msg = clip_msg::decode(&body).map_err(|_| StreamGone)?;
            match end.hand_over(|| self.events.send(Event::Sent(msg))) {
                Some(sent) => sent.map(|()| true).map_err(|_| StreamGone),
                None => Ok(false),
            }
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

    /// A provider over a fake clipboard. The Controller holds its grant.
    fn service_over(fake: &Arc<MemoryPlatform>) -> ClipboardService {
        ClipboardService::new(Box::new(Arc::clone(fake)), records())
            .expect("service")
            .with_grant_check(Arc::new(|_| true))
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

    /// A watch request, as the Controller sends it.
    fn watch_request() -> Inbound {
        Inbound::Body(
            clip_msg::encode(&ClipMsg::ClipWatch {
                include_concealed: false,
            })
            .expect("encode"),
        )
    }

    /// When the end signal and a change are ready at once, the wait of a
    /// watch gives the end. No read for the change follows.
    ///
    /// Falsification: drop `biased;` in `next_change`. The wait then
    /// picks a ready branch at random, and one of the 40 rounds gives
    /// the change.
    #[tokio::test]
    async fn the_end_wins_over_a_ready_change() {
        for round in 0..40 {
            let (mut stream, _far) = stream();
            let changes = watch::Sender::new(0u64);
            let mut seen = changes.subscribe();
            changes.send_replace(1);
            let (end, mut ended) = watch::channel(false);
            end.send_replace(true);
            let next = next_change(&mut stream, &mut seen, &mut ended)
                .await
                .expect("the stream stays");
            assert_eq!(next, Next::Revoked, "round {round}");
        }
    }

    /// A watch that the revoke ends before its first read ends with the
    /// end code. It reads nothing and sends no item.
    ///
    /// The grant check holds the watch after its registration. The
    /// revoke then signals the end, and the check still finds the grant.
    ///
    /// Falsification: drop the end check at the top of the loop of
    /// `serve_watch`. The watch then reads the clipboard once, and the
    /// read count goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_watch_ended_at_its_registration_reads_nothing() {
        let fake = Arc::new(MemoryPlatform::new());
        fake.put(Snapshot {
            text: Some(b"kept".to_vec()),
            ..Snapshot::default()
        });
        let (entered, at_check) = std::sync::mpsc::channel::<()>();
        let (go, wait_go) = std::sync::mpsc::channel::<()>();
        let wait_go = Mutex::new(wait_go);
        let check: GrantCheck = Arc::new(move |_| {
            let _ = entered.send(());
            if let Ok(wait_go) = wait_go.lock() {
                let _ = wait_go.recv_timeout(Duration::from_secs(10));
            }
            true
        });
        let service = Arc::new(service_over(&fake).with_grant_check(check));
        let reads = fake.read_calls();
        let (stream, mut far) = stream();
        far.to_task.send(watch_request()).expect("send");
        let task = Arc::clone(&service);
        let serving = tokio::spawn(async move { task.serve(stream, peer()).await });
        tokio::task::spawn_blocking(move || at_check.recv_timeout(Duration::from_secs(10)))
            .await
            .expect("the wait ends")
            .expect("the watch reaches its grant check");
        assert_eq!(
            service.end_streams_of(&peer().id),
            1,
            "the revoke ends the watch"
        );
        let ended = service
            .wait_for_stream_ends(&peer().id, Duration::ZERO)
            .await;
        assert_eq!(ended, 0, "the held watch has not ended yet");
        go.send(()).expect("release the check");
        let first = next_sent(&mut far.from_task, Duration::from_secs(5)).await;
        assert_eq!(
            first,
            Some(Event::Sent(ClipMsg::Error {
                code: clip_msg::END_GRANT_REVOKED.to_string()
            }))
        );
        // The Controller closes after the end code.
        drop(far.to_task);
        assert_eq!(
            next_sent(&mut far.from_task, Duration::from_secs(5)).await,
            Some(Event::Closed)
        );
        tokio::time::timeout(Duration::from_secs(5), serving)
            .await
            .expect("the task ends")
            .expect("the task ends cleanly");
        assert_eq!(fake.read_calls(), reads, "the ended watch reads nothing");
    }

    /// A watch of a Controller whose grant is gone ends at once with the
    /// end code. It reads nothing and sends no item.
    ///
    /// Falsification: drop the grant check after the registration in
    /// `serve_watch`. The watch then sends the current item, and the case
    /// goes RED.
    #[tokio::test]
    async fn a_watch_without_a_grant_ends_at_once() {
        let fake = Arc::new(MemoryPlatform::new());
        fake.put(Snapshot {
            text: Some(b"kept".to_vec()),
            ..Snapshot::default()
        });
        let service = service_over(&fake).with_grant_check(Arc::new(|_| false));
        let reads = fake.read_calls();
        let events = exchange_open(&service).await;
        assert_eq!(
            events,
            [
                Event::Sent(ClipMsg::Error {
                    code: clip_msg::END_GRANT_REVOKED.to_string()
                }),
                Event::Closed,
            ]
        );
        assert_eq!(
            fake.read_calls(),
            reads,
            "no read for a watch with no grant"
        );
    }

    /// Serve one watch whose Controller closes after its request.
    async fn exchange_open(service: &ClipboardService) -> Vec<Event> {
        let (stream, mut far) = stream();
        far.to_task.send(watch_request()).expect("send");
        drop(far.to_task);
        tokio::time::timeout(Duration::from_secs(5), service.serve(stream, peer()))
            .await
            .expect("the watch ends at once");
        let mut events = Vec::new();
        while let Ok(event) = far.from_task.try_recv() {
            if !matches!(event, Event::Credit(_)) {
                events.push(event);
            }
        }
        events
    }

    /// A stream whose sends wait for credit, as a Session stream does.
    struct CreditStream {
        inner: TestStream,
        credit: Arc<tokio::sync::Semaphore>,
    }

    impl ClipStream for CreditStream {
        async fn next_event(&mut self) -> Inbound {
            self.inner.next_event().await
        }
        async fn send(&mut self, body: Vec<u8>) -> Result<(), StreamGone> {
            let permit = self.credit.acquire().await.map_err(|_| StreamGone)?;
            permit.forget();
            self.inner.send(body).await
        }
        async fn send_unless_ended(
            &mut self,
            body: Vec<u8>,
            end: &EndState,
        ) -> Result<bool, StreamGone> {
            let permit = self.credit.acquire().await.map_err(|_| StreamGone)?;
            permit.forget();
            self.inner.send_unless_ended(body, end).await
        }
        async fn grant_credit(&mut self, bytes: u32) {
            self.inner.grant_credit(bytes).await;
        }
        async fn close(&mut self) {
            self.inner.close().await;
        }
        async fn report_violation(&mut self) {
            self.inner.report_violation().await;
        }
    }

    /// The end signal stops an item whose send waits for credit. The rest
    /// of the item never goes out. The end code follows once the
    /// Controller gives credit again. A copy after the revoke never
    /// reaches the Controller.
    ///
    /// Falsification: send the messages of an item without the end
    /// signal in `send_part`. The held chunk then goes out after the
    /// signal, and the case goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_end_stops_an_item_that_waits_for_credit() {
        let fake = Arc::new(MemoryPlatform::new());
        fake.put(Snapshot {
            text: Some(vec![b'a'; CHUNK_LIMIT * 2 + 1]),
            ..Snapshot::default()
        });
        let service = Arc::new(service_over(&fake));
        let (inner, mut far) = stream();
        // Credit for the header and the first chunk only.
        let credit = Arc::new(tokio::sync::Semaphore::new(2));
        let stream = CreditStream {
            inner,
            credit: Arc::clone(&credit),
        };
        far.to_task.send(watch_request()).expect("send");
        let task = Arc::clone(&service);
        let serving = tokio::spawn(async move { task.serve(stream, peer()).await });
        let header = next_sent(&mut far.from_task, Duration::from_secs(5)).await;
        assert!(
            matches!(header, Some(Event::Sent(ClipMsg::ClipItem { .. }))),
            "{header:?}"
        );
        let chunk = next_sent(&mut far.from_task, Duration::from_secs(5)).await;
        assert!(
            matches!(chunk, Some(Event::Sent(ClipMsg::Chunk { .. }))),
            "{chunk:?}"
        );
        // The second chunk waits for credit now.
        assert_eq!(
            next_sent(&mut far.from_task, Duration::from_millis(200)).await,
            None
        );
        let revoke = {
            let service = Arc::clone(&service);
            tokio::spawn(async move {
                service.end_streams_of(&peer().id);
                service
                    .wait_for_stream_ends(&peer().id, Duration::from_secs(5))
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        let reads = fake.read_calls();
        fake.put(Snapshot {
            text: Some(b"after the revoke".to_vec()),
            ..Snapshot::default()
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        credit.add_permits(16);
        assert_eq!(
            next_sent(&mut far.from_task, Duration::from_secs(5)).await,
            Some(Event::Sent(ClipMsg::Error {
                code: clip_msg::END_GRANT_REVOKED.to_string()
            })),
            "the end code comes next: no rest of the item"
        );
        // The Controller closes after the end code.
        drop(far.to_task);
        let ended = tokio::time::timeout(Duration::from_secs(5), revoke)
            .await
            .expect("the revoke ends")
            .expect("the revoke task ends");
        assert_eq!(ended, 1, "the held watch ends within the bound");
        assert_eq!(
            next_sent(&mut far.from_task, Duration::from_secs(5)).await,
            Some(Event::Closed)
        );
        tokio::time::timeout(Duration::from_secs(5), serving)
            .await
            .expect("the task ends")
            .expect("the task ends cleanly");
        assert_eq!(fake.read_calls(), reads, "no read after the end signal");
    }

    /// A stream whose revoke lands between the wait for room and the
    /// hand-over of one message. A revoke on another thread can do that.
    struct RaceStream {
        inner: TestStream,
        /// The number of the message whose hand-over meets the revoke.
        revoke_at: usize,
        /// The number of hand-overs so far.
        sends: usize,
    }

    impl ClipStream for RaceStream {
        async fn next_event(&mut self) -> Inbound {
            self.inner.next_event().await
        }
        async fn send(&mut self, body: Vec<u8>) -> Result<(), StreamGone> {
            self.inner.send(body).await
        }
        async fn send_unless_ended(
            &mut self,
            body: Vec<u8>,
            end: &EndState,
        ) -> Result<bool, StreamGone> {
            self.sends += 1;
            if self.sends == self.revoke_at {
                end.set();
            }
            self.inner.send_unless_ended(body, end).await
        }
        async fn grant_credit(&mut self, bytes: u32) {
            self.inner.grant_credit(bytes).await;
        }
        async fn close(&mut self) {
            self.inner.close().await;
        }
        async fn report_violation(&mut self) {
            self.inner.report_violation().await;
        }
    }

    /// The messages that the task sent, with no credit, until the task
    /// ends or two seconds pass.
    async fn sent_until_the_end(far: &mut FarEnd) -> Vec<Event> {
        let mut events = Vec::new();
        while let Some(event) = next_sent(&mut far.from_task, Duration::from_secs(2)).await {
            let end = matches!(
                &event,
                Event::Sent(ClipMsg::Error { code }) if code == clip_msg::END_GRANT_REVOKED
            );
            events.push(event);
            if end {
                break;
            }
        }
        events
    }

    /// The end code of a revoke, as the task sends it.
    fn revoke_end() -> Event {
        Event::Sent(ClipMsg::Error {
            code: clip_msg::END_GRANT_REVOKED.to_string(),
        })
    }

    /// A revoke that lands after the wait for room and before the
    /// hand-over stops the message. The end signal was not set when the
    /// send began, so only the check in the hand-over sees the revoke.
    /// The rest of the item never goes out, and the end code follows.
    ///
    /// Falsification: let `EndState::hand_over` ignore the state. The
    /// chunk then goes out after the revoke, and the case goes RED.
    #[tokio::test]
    async fn a_revoke_at_the_hand_over_stops_the_message() {
        let fake = Arc::new(MemoryPlatform::new());
        fake.put(Snapshot {
            text: Some(b"held".to_vec()),
            ..Snapshot::default()
        });
        let service = Arc::new(service_over(&fake));
        let (inner, mut far) = stream();
        let stream = RaceStream {
            inner,
            revoke_at: 2,
            sends: 0,
        };
        far.to_task.send(watch_request()).expect("send");
        let task = Arc::clone(&service);
        let serving = tokio::spawn(async move { task.serve(stream, peer()).await });
        let events = sent_until_the_end(&mut far).await;
        assert!(
            matches!(events.first(), Some(Event::Sent(ClipMsg::ClipItem { .. }))),
            "{events:?}"
        );
        assert_eq!(events.len(), 2, "no message after the revoke: {events:?}");
        assert_eq!(events.last(), Some(&revoke_end()));
        drop(far.to_task);
        tokio::time::timeout(Duration::from_secs(5), serving)
            .await
            .expect("the task ends")
            .expect("the task ends cleanly");
    }

    /// A get of a Controller whose grant is gone ends at once with the end
    /// code. It reads nothing and sends no item.
    ///
    /// Falsification: drop the grant check in `serve_get`. The get then
    /// sends the item, and the case goes RED.
    #[tokio::test]
    async fn a_get_without_a_grant_reads_nothing() {
        let fake = Arc::new(MemoryPlatform::new());
        fake.put(Snapshot {
            text: Some(b"kept".to_vec()),
            ..Snapshot::default()
        });
        let service = service_over(&fake).with_grant_check(Arc::new(|_| false));
        let reads = fake.read_calls();
        let events = exchange(&service, vec![ClipMsg::ClipGet { want: Want::Any }]).await;
        assert_eq!(events, [revoke_end(), Event::Closed]);
        assert_eq!(fake.read_calls(), reads, "no read for a get with no grant");
    }

    /// A set of a Controller whose grant is gone ends with the end code.
    /// The clipboard stays as it was.
    ///
    /// Falsification: drop the grant check in `serve_set`. The write then
    /// lands, and the case goes RED.
    #[tokio::test]
    async fn a_set_without_a_grant_writes_nothing() {
        let fake = Arc::new(MemoryPlatform::new());
        fake.put(Snapshot {
            text: Some(b"kept".to_vec()),
            ..Snapshot::default()
        });
        let service = service_over(&fake).with_grant_check(Arc::new(|_| false));
        let writes = fake.write_calls();
        let events = exchange(&service, set_messages(b"planted")).await;
        assert_eq!(events, [revoke_end(), Event::Closed]);
        assert_eq!(
            fake.write_calls(),
            writes,
            "no write for a set with no grant"
        );
        assert_eq!(fake.item().text.as_deref(), Some(&b"kept"[..]));
    }

    /// A service built with no grant check fails closed: a get of any
    /// Controller ends with the end code.
    ///
    /// Falsification: let the default check answer true in
    /// `ClipboardService::new`. The get then sends the item, and the case
    /// goes RED.
    #[tokio::test]
    async fn a_service_with_no_grant_check_refuses() {
        let fake = Arc::new(MemoryPlatform::new());
        fake.put(Snapshot {
            text: Some(b"kept".to_vec()),
            ..Snapshot::default()
        });
        let service =
            ClipboardService::new(Box::new(Arc::clone(&fake)), records()).expect("service");
        let events = exchange(&service, vec![ClipMsg::ClipGet { want: Want::Any }]).await;
        assert_eq!(events, [revoke_end(), Event::Closed]);
    }

    /// A revoke during the upload of a set ends the set at once with the
    /// end code. The rest of the upload is taken and dropped. The write
    /// never lands, and the stream closes after the Controller closes.
    ///
    /// Falsification: serve the set with an end that is not in the list
    /// of the provider. The revoke then misses the set, no end code comes
    /// during the upload, and the case goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_revoke_during_an_upload_ends_the_set() {
        let fake = Arc::new(MemoryPlatform::new());
        fake.put(Snapshot {
            text: Some(b"kept".to_vec()),
            ..Snapshot::default()
        });
        let service = Arc::new(service_over(&fake));
        let writes = fake.write_calls();
        let data = b"planted by a revoked Controller";
        let messages = set_messages(data);
        let (stream, mut far) = stream();
        let body = |msg: &ClipMsg| Inbound::Body(clip_msg::encode(msg).expect("encode"));
        far.to_task
            .send(body(&ClipMsg::ClipSet {
                kind: ItemType::Text,
                size: len_u64(data.len()),
            }))
            .expect("send");
        let task = Arc::clone(&service);
        let serving = tokio::spawn(async move { task.serve(stream, peer()).await });
        assert!(
            eventually(|| service.streams.lock().is_ok_and(|list| list.len() == 1)).await,
            "the set registers"
        );
        assert_eq!(service.end_streams_of(&peer().id), 1);
        assert_eq!(
            next_sent(&mut far.from_task, Duration::from_secs(5)).await,
            Some(revoke_end()),
            "the end code comes during the upload"
        );
        for msg in &messages[1..] {
            far.to_task.send(body(msg)).expect("send");
        }
        drop(far.to_task);
        tokio::time::timeout(Duration::from_secs(5), serving)
            .await
            .expect("the task ends")
            .expect("the task ends cleanly");
        let rest: Vec<Event> = std::iter::from_fn(|| far.from_task.try_recv().ok())
            .filter(|event| !matches!(event, Event::Credit(_)))
            .collect();
        assert_eq!(rest, [Event::Closed], "no answer after the end code");
        assert_eq!(fake.write_calls(), writes, "the write never lands");
        assert_eq!(fake.item().text.as_deref(), Some(&b"kept"[..]));
    }

    /// A revoke stops a get whose item waits for credit. The rest of the
    /// item never goes out, and the end code follows the credit.
    ///
    /// Falsification: serve the get with an end that is not in the list
    /// of the provider. The revoke then misses the get, the item ends
    /// whole, and the case goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_revoke_stops_a_get_that_waits_for_credit() {
        let fake = Arc::new(MemoryPlatform::new());
        fake.put(Snapshot {
            text: Some(vec![b'a'; CHUNK_LIMIT * 2 + 1]),
            ..Snapshot::default()
        });
        let service = Arc::new(service_over(&fake));
        let (inner, mut far) = stream();
        // Credit for the header and the first chunk only.
        let credit = Arc::new(tokio::sync::Semaphore::new(2));
        let stream = CreditStream {
            inner,
            credit: Arc::clone(&credit),
        };
        far.to_task
            .send(Inbound::Body(
                clip_msg::encode(&ClipMsg::ClipGet { want: Want::Text }).expect("encode"),
            ))
            .expect("send");
        let task = Arc::clone(&service);
        let serving = tokio::spawn(async move { task.serve(stream, peer()).await });
        let header = next_sent(&mut far.from_task, Duration::from_secs(5)).await;
        assert!(
            matches!(header, Some(Event::Sent(ClipMsg::ClipItem { .. }))),
            "{header:?}"
        );
        let chunk = next_sent(&mut far.from_task, Duration::from_secs(5)).await;
        assert!(
            matches!(chunk, Some(Event::Sent(ClipMsg::Chunk { .. }))),
            "{chunk:?}"
        );
        assert_eq!(service.end_streams_of(&peer().id), 1);
        // The wait starts in a task before the close of the Controller,
        // as the revoke starts it. The get then still stands in the list.
        let waiting = start_stream_wait(&service).await;
        credit.add_permits(16);
        assert_eq!(
            next_sent(&mut far.from_task, Duration::from_secs(5)).await,
            Some(revoke_end()),
            "the end code comes next: no rest of the item"
        );
        drop(far.to_task);
        let ended = tokio::time::timeout(Duration::from_secs(10), waiting)
            .await
            .expect("the wait ends")
            .expect("the wait task ends");
        assert_eq!(ended, 1, "the get ends within the bound");
        tokio::time::timeout(Duration::from_secs(5), serving)
            .await
            .expect("the task ends")
            .expect("the task ends cleanly");
    }

    /// Start the wait for the stream ends of the Controller in a task.
    ///
    /// The answer comes after the first poll of the wait. That poll reads
    /// the list of the provider, so a later close still counts.
    async fn start_stream_wait(service: &Arc<ClipboardService>) -> tokio::task::JoinHandle<usize> {
        let service = Arc::clone(service);
        let (listed, was_listed) = oneshot::channel();
        let waiting = tokio::spawn(async move {
            let controller = peer();
            let wait = service.wait_for_stream_ends(&controller.id, Duration::from_secs(5));
            tokio::pin!(wait);
            // A timeout of zero polls the wait once.
            let first = tokio::time::timeout(Duration::ZERO, &mut wait).await;
            let _ = listed.send(());
            match first {
                Ok(ended) => ended,
                Err(_) => wait.await,
            }
        });
        was_listed.await.expect("the wait reads the list");
        waiting
    }

    /// The bodies of the messages of a set of one text.
    fn set_bodies(data: &[u8]) -> Vec<Inbound> {
        set_messages(data)
            .iter()
            .map(|msg| Inbound::Body(clip_msg::encode(msg).expect("encode")))
            .collect()
    }

    /// Wait for a number of credit events of a stream, and keep every
    /// other event.
    async fn credits(far: &mut FarEnd, count: usize) -> Vec<Event> {
        let mut seen = 0;
        let mut other = Vec::new();
        while seen < count {
            let event = tokio::time::timeout(Duration::from_secs(5), far.from_task.recv())
                .await
                .expect("an event in time")
                .expect("the task stays");
            match event {
                Event::Credit(_) => seen += 1,
                event => other.push(event),
            }
        }
        other
    }

    /// A set whose write waits in the queue of the actor when the revoke
    /// comes never writes. A slow read holds the actor, and the set
    /// queues its write behind it. The revoke then removes the grant and
    /// sets the end state. The actor finds the state set at the write.
    /// The clipboard stays, and the set ends with the end code.
    ///
    /// Falsification: let the actor write without the hand-over of the
    /// end state in `run_actor`. The queued write then lands after the
    /// removal, and the case goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_write_queued_before_a_revoke_never_lands() {
        const READ_DELAY: Duration = Duration::from_millis(1500);
        let fake = Arc::new(MemoryPlatform::new());
        fake.put(Snapshot {
            text: Some(b"kept".to_vec()),
            ..Snapshot::default()
        });
        let service = Arc::new(service_over(&fake));
        let writes = fake.write_calls();
        fake.delay_reads(READ_DELAY);
        let reads = fake.read_calls();
        // A watch of the same Controller reads first, slowly.
        let (watch, watch_far) = stream();
        watch_far.to_task.send(watch_request()).expect("send");
        let task = Arc::clone(&service);
        let watching = tokio::spawn(async move { task.serve(watch, peer()).await });
        assert!(
            eventually(|| fake.read_calls() > reads).await,
            "the slow read starts"
        );
        let read_started = Instant::now();
        let (set, mut far) = stream();
        for body in set_bodies(b"planted") {
            far.to_task.send(body).expect("send");
        }
        let task = Arc::clone(&service);
        let setting = tokio::spawn(async move { task.serve(set, peer()).await });
        // The set takes its three messages. It then queues its write
        // with no wait.
        assert_eq!(credits(&mut far, 3).await, []);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(read_started.elapsed() < READ_DELAY, "the read still runs");
        assert_eq!(fake.write_calls(), writes, "the write waits in the queue");
        let removed = service.end_streams_with_removal(&peer().id, || Ok::<bool, ()>(true));
        assert_eq!(removed, Ok(true));
        assert_eq!(
            next_sent(&mut far.from_task, Duration::from_secs(5)).await,
            Some(revoke_end()),
            "the set ends with the end code"
        );
        tokio::time::sleep(READ_DELAY).await;
        assert_eq!(fake.write_calls(), writes, "the queued write never runs");
        assert_eq!(fake.item().text.as_deref(), Some(&b"kept"[..]));
        drop(far.to_task);
        drop(watch_far.to_task);
        for serving in [setting, watching] {
            tokio::time::timeout(Duration::from_secs(5), serving)
                .await
                .expect("the task ends")
                .expect("the task ends cleanly");
        }
        let rest: Vec<Event> = std::iter::from_fn(|| far.from_task.try_recv().ok())
            .filter(|event| !matches!(event, Event::Credit(_)))
            .collect();
        assert_eq!(rest, [Event::Closed], "no `clip_done` after the end code");
    }

    /// The platform write of a set holds the lock of its end state. A
    /// revoke that comes during the write waits for it. The write lands
    /// before the removal of the grant. The write takes one second. The
    /// removal runs on another thread, and it runs only after the write
    /// installed the item.
    ///
    /// Falsification: run the removal in `end_streams_with_removal`
    /// before the locks of the end states. The removal then comes during
    /// the write, before the item lands, and the case goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_removal_waits_for_a_write_under_the_lock() {
        const WRITE: Duration = Duration::from_secs(1);
        let fake = Arc::new(MemoryPlatform::new());
        fake.put(Snapshot {
            text: Some(b"kept".to_vec()),
            ..Snapshot::default()
        });
        let service = Arc::new(service_over(&fake));
        let writes = fake.write_calls();
        fake.delay_writes(WRITE);
        let (set, mut far) = stream();
        for body in set_bodies(b"planted") {
            far.to_task.send(body).expect("send");
        }
        let task = Arc::clone(&service);
        let setting = tokio::spawn(async move { task.serve(set, peer()).await });
        assert!(
            eventually(|| fake.write_calls() == writes + 1).await,
            "the write runs"
        );
        let write_started = Instant::now();
        let revoke = {
            let service = Arc::clone(&service);
            let fake = Arc::clone(&fake);
            std::thread::spawn(move || {
                let mut at_removal = None;
                let removed = service.end_streams_with_removal(&peer().id, || {
                    at_removal = Some((fake.write_calls(), fake.writes()));
                    Ok::<bool, ()>(true)
                });
                (removed, at_removal)
            })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(write_started.elapsed() < WRITE, "the write still runs");
        assert!(!revoke.is_finished(), "the removal waits for the write");
        let (removed, at_removal) = tokio::task::spawn_blocking(move || revoke.join())
            .await
            .expect("the join task ends")
            .expect("the revoke thread ends");
        assert_eq!(removed, Ok(true));
        assert_eq!(
            at_removal,
            Some((writes + 1, 1)),
            "the removal comes after the write landed"
        );
        assert_eq!(fake.item().text.as_deref(), Some(&b"planted"[..]));
        // The write landed before the removal. The set answers with
        // `clip_done` or with the end code.
        let answer = next_sent(&mut far.from_task, Duration::from_secs(5)).await;
        assert!(
            matches!(answer, Some(Event::Sent(ClipMsg::ClipDone { .. })))
                || answer == Some(revoke_end()),
            "{answer:?}"
        );
        drop(far.to_task);
        tokio::time::timeout(Duration::from_secs(5), setting)
            .await
            .expect("the task ends")
            .expect("the task ends cleanly");
    }

    /// A poisoned stream list still registers each stream, and the
    /// revoke still ends it. The wait of the revoke still counts its
    /// close.
    ///
    /// Falsification: give up at a poisoned lock in `end_streams_of`. The
    /// revoke then ends no stream, and the case goes RED. Give up at a
    /// poisoned lock in `wait_for_stream_ends`. The wait then counts no
    /// close, and the case goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_poisoned_stream_list_still_ends_the_streams() {
        let fake = Arc::new(MemoryPlatform::new());
        fake.put(Snapshot {
            text: Some(b"kept".to_vec()),
            ..Snapshot::default()
        });
        let service = Arc::new(service_over(&fake));
        let poisoner = Arc::clone(&service);
        let poisoned = std::thread::spawn(move || {
            let _list = poisoner.streams.lock();
            panic!("poison the stream list");
        })
        .join();
        assert!(poisoned.is_err(), "the thread panicked");
        assert!(service.streams.is_poisoned());
        let (stream, mut far) = stream();
        far.to_task.send(watch_request()).expect("send");
        let task = Arc::clone(&service);
        let serving = tokio::spawn(async move { task.serve(stream, peer()).await });
        let header = next_sent(&mut far.from_task, Duration::from_secs(5)).await;
        assert!(
            matches!(header, Some(Event::Sent(ClipMsg::ClipItem { .. }))),
            "{header:?}"
        );
        assert_eq!(
            service.end_streams_of(&peer().id),
            1,
            "the revoke ends the watch"
        );
        let waiting = start_stream_wait(&service).await;
        let events = sent_until_the_end(&mut far).await;
        assert_eq!(events.last(), Some(&revoke_end()), "{events:?}");
        drop(far.to_task);
        tokio::time::timeout(Duration::from_secs(5), serving)
            .await
            .expect("the task ends")
            .expect("the task ends cleanly");
        let ended = tokio::time::timeout(Duration::from_secs(10), waiting)
            .await
            .expect("the wait ends")
            .expect("the wait task ends");
        assert_eq!(ended, 1, "the wait counts the close of the watch");
    }

    /// Wait until a watch sent one whole item, and give the other events.
    async fn whole_item(far: &mut FarEnd) -> Vec<Event> {
        let mut events = Vec::new();
        while let Some(event) = next_sent(&mut far.from_task, Duration::from_secs(5)).await {
            let end = matches!(event, Event::Sent(ClipMsg::ClipEnd { .. }));
            events.push(event);
            if end {
                return events;
            }
        }
        panic!("no whole item: {events:?}");
    }

    /// A removal that fails, and one that gives false, end no stream. A
    /// watch and a set of the Controller stand during both. The watch
    /// then still sends a new copy. The set then still writes. A later
    /// removal that gives true still ends the watch.
    ///
    /// The case gives the platform no busy answer. The watch can read a
    /// second time for one change, and that read could take it. The
    /// busy tries after a failed removal have their own cases.
    ///
    /// Falsification: in `end_streams_with_removal`, set the end states
    /// before the answer of the removal is checked. The watch and the
    /// set then end at the failed removal, and the case goes RED. Never
    /// clear the mark of the revoke. The write of the set then waits for
    /// the clear, and the case goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_removal_ends_no_stream() {
        let fake = Arc::new(MemoryPlatform::new());
        fake.put(Snapshot {
            text: Some(b"kept".to_vec()),
            ..Snapshot::default()
        });
        let service = Arc::new(service_over(&fake));
        let (watch, mut watch_far) = stream();
        watch_far.to_task.send(watch_request()).expect("send");
        let task = Arc::clone(&service);
        let watching = tokio::spawn(async move { task.serve(watch, peer()).await });
        let first = whole_item(&mut watch_far).await;
        assert!(
            matches!(first.first(), Some(Event::Sent(ClipMsg::ClipItem { .. }))),
            "{first:?}"
        );
        // The set takes its request and its chunk. Its end comes after
        // the failed removals.
        let (set, mut set_far) = stream();
        let mut bodies = set_bodies(b"after a failed removal");
        let set_end = bodies.pop().expect("the end of the set");
        for body in bodies {
            set_far.to_task.send(body).expect("send");
        }
        let task = Arc::clone(&service);
        let setting = tokio::spawn(async move { task.serve(set, peer()).await });
        assert_eq!(credits(&mut set_far, 2).await, []);
        assert!(
            eventually(|| service.streams.lock().is_ok_and(|list| list.len() == 2)).await,
            "both streams stand in the list"
        );
        assert_eq!(
            service.end_streams_with_removal(&peer().id, || Err::<bool, &str>("the store failed")),
            Err("the store failed")
        );
        assert_eq!(
            service.end_streams_with_removal(&peer().id, || Ok::<bool, &str>(false)),
            Ok(false)
        );
        // A later message of the watch still passes.
        fake.put(Snapshot {
            text: Some(b"a new copy".to_vec()),
            ..Snapshot::default()
        });
        let next = whole_item(&mut watch_far).await;
        assert!(
            matches!(next.first(), Some(Event::Sent(ClipMsg::ClipItem { .. }))),
            "the watch sends the new copy: {next:?}"
        );
        // A later write of the set still lands.
        let writes = fake.write_calls();
        set_far.to_task.send(set_end).expect("send");
        let done = next_sent(&mut set_far.from_task, Duration::from_secs(5)).await;
        assert!(
            matches!(done, Some(Event::Sent(ClipMsg::ClipDone { .. }))),
            "the set writes: {done:?}"
        );
        assert_eq!(fake.write_calls(), writes + 1, "one try lands");
        assert_eq!(
            fake.item().text.as_deref(),
            Some(&b"after a failed removal"[..])
        );
        drop(set_far.to_task);
        tokio::time::timeout(Duration::from_secs(5), setting)
            .await
            .expect("the set ends")
            .expect("the set ends cleanly");
        // A removal that gives true still ends the watch.
        assert_eq!(
            service.end_streams_with_removal(&peer().id, || Ok::<bool, &str>(true)),
            Ok(true)
        );
        let events = sent_until_the_end(&mut watch_far).await;
        assert_eq!(events.last(), Some(&revoke_end()), "{events:?}");
        drop(watch_far.to_task);
        tokio::time::timeout(Duration::from_secs(5), watching)
            .await
            .expect("the watch ends")
            .expect("the watch ends cleanly");
    }

    /// A removal that panics poisons the stream list and the end state
    /// of the watch. The revoke path still works after that. The watch
    /// still sends a new copy. A second watch still registers. The next
    /// removal ends both watches, and its wait counts both closes.
    ///
    /// Falsification: in `end_streams_with_removal`, give up at a
    /// poisoned list and run only the removal. The next removal then
    /// ends no watch, and the case goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_poisoned_stream_list_still_ends_the_streams_at_the_removal() {
        let fake = Arc::new(MemoryPlatform::new());
        fake.put(Snapshot {
            text: Some(b"kept".to_vec()),
            ..Snapshot::default()
        });
        let service = Arc::new(service_over(&fake));
        let (first, mut first_far) = stream();
        first_far.to_task.send(watch_request()).expect("send");
        let task = Arc::clone(&service);
        let first_task = tokio::spawn(async move { task.serve(first, peer()).await });
        whole_item(&mut first_far).await;
        let poisoner = Arc::clone(&service);
        let poisoned = std::thread::spawn(move || {
            let _ = poisoner.end_streams_with_removal(&peer().id, || -> Result<bool, ()> {
                panic!("the removal panics")
            });
        })
        .join();
        assert!(poisoned.is_err(), "the removal panicked");
        assert!(service.streams.is_poisoned(), "the stream list is poisoned");
        fake.put(Snapshot {
            text: Some(b"a new copy".to_vec()),
            ..Snapshot::default()
        });
        let next = whole_item(&mut first_far).await;
        assert!(
            matches!(next.first(), Some(Event::Sent(ClipMsg::ClipItem { .. }))),
            "the watch still sends: {next:?}"
        );
        let (second, mut second_far) = stream();
        second_far.to_task.send(watch_request()).expect("send");
        let task = Arc::clone(&service);
        let second_task = tokio::spawn(async move { task.serve(second, peer()).await });
        whole_item(&mut second_far).await;
        assert_eq!(
            service.end_streams_with_removal(&peer().id, || Ok::<bool, ()>(true)),
            Ok(true)
        );
        let waiting = start_stream_wait(&service).await;
        for far in [&mut first_far, &mut second_far] {
            let events = sent_until_the_end(far).await;
            assert_eq!(events.last(), Some(&revoke_end()), "{events:?}");
        }
        drop(first_far.to_task);
        drop(second_far.to_task);
        for serving in [first_task, second_task] {
            tokio::time::timeout(Duration::from_secs(5), serving)
                .await
                .expect("the watch ends")
                .expect("the watch ends cleanly");
        }
        let ended = tokio::time::timeout(Duration::from_secs(10), waiting)
            .await
            .expect("the wait ends")
            .expect("the wait task ends");
        assert_eq!(ended, 2, "the wait counts both closes");
    }

    /// A revoke that waits for a running platform write lets no further
    /// try of that write start. Each try takes one second and the platform
    /// answers busy. The revoke comes during the first try, and its
    /// removal gives true. The removal comes after that one try. No
    /// further try comes, and nothing lands. The set reads the end code of
    /// the revoke, never `clipboard_busy`, and no `clip_done`.
    ///
    /// Falsification: in `run_actor`, run all tries of the write in one
    /// hand-over with `retry_busy`. The revoke then waits for all three
    /// tries, and the case goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_revoke_stops_the_busy_tries_of_a_running_write() {
        const TRY: Duration = Duration::from_secs(1);
        let fake = Arc::new(MemoryPlatform::new());
        fake.put(Snapshot {
            text: Some(b"kept".to_vec()),
            ..Snapshot::default()
        });
        let service = Arc::new(service_over(&fake));
        fake.delay_writes(TRY);
        fake.busy_times(2);
        let (set, mut far) = stream();
        for body in set_bodies(b"planted") {
            far.to_task.send(body).expect("send");
        }
        let task = Arc::clone(&service);
        let setting = tokio::spawn(async move { task.serve(set, peer()).await });
        assert!(
            eventually(|| fake.write_calls() == 1).await,
            "the first try runs"
        );
        let (removed, at_removal, waited) =
            revoke_on_a_thread(&service, &fake, Ok::<bool, ()>(true)).await;
        assert_eq!(removed, Ok(true));
        assert_eq!(at_removal, 1, "the removal comes after one try");
        assert!(
            waited < TRY + TRY / 2,
            "the revoke waits for one try: {waited:?}"
        );
        let answer = sent_until_the_end(&mut far).await;
        assert_eq!(
            answer.last(),
            Some(&revoke_end()),
            "the set ends with the end code: {answer:?}"
        );
        assert!(
            !answer.iter().any(|event| matches!(
                event,
                Event::Sent(ClipMsg::ClipDone { .. } | ClipMsg::Error { .. })
            ) && *event != revoke_end()),
            "no `clip_done` and no busy code: {answer:?}"
        );
        tokio::time::sleep(TRY * 2).await;
        assert_eq!(fake.write_calls(), 1, "no further try");
        assert_eq!(fake.writes(), 0, "the write never lands");
        assert_eq!(fake.item().text.as_deref(), Some(&b"kept"[..]));
        drop(far.to_task);
        tokio::time::timeout(Duration::from_secs(5), setting)
            .await
            .expect("the task ends")
            .expect("the task ends cleanly");
    }

    /// Run `end_streams_with_removal` for the Controller on a thread. The
    /// removal gives `answer`. The result holds the answer of the call,
    /// the write calls at the removal, and the time of the call.
    async fn revoke_on_a_thread(
        service: &Arc<ClipboardService>,
        fake: &Arc<MemoryPlatform>,
        answer: Result<bool, ()>,
    ) -> (Result<bool, ()>, u64, Duration) {
        let service = Arc::clone(service);
        let fake = Arc::clone(fake);
        let revoke = std::thread::spawn(move || {
            let started = Instant::now();
            let mut at_removal = None;
            let removed = service.end_streams_with_removal(&peer().id, || {
                at_removal = Some(fake.write_calls());
                answer
            });
            (removed, at_removal, started.elapsed())
        });
        let (removed, at_removal, waited) = tokio::task::spawn_blocking(move || revoke.join())
            .await
            .expect("the join task ends")
            .expect("the revoke thread ends");
        (removed, at_removal.expect("the removal runs"), waited)
    }

    /// A revoke during a busy write whose removal fails or gives false
    /// ends nothing. Each try takes half a second, and the platform
    /// answers busy twice. The revoke comes during the first try. Its
    /// removal comes after that try. The write then makes its second and
    /// third try, as for no revoke. The third try lands, and the set
    /// reads `clip_done`.
    ///
    /// Falsification: in `run_actor`, run all tries of the write in one
    /// hand-over. Stop them at the mark of a revoke, as the earlier code
    /// did. The set then reads `clipboard_busy` after one try, and the
    /// case goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_busy_write_makes_its_tries_after_a_failed_removal() {
        const TRY: Duration = Duration::from_millis(500);
        for answer in [Err(()), Ok(false)] {
            let fake = Arc::new(MemoryPlatform::new());
            fake.put(Snapshot {
                text: Some(b"kept".to_vec()),
                ..Snapshot::default()
            });
            let service = Arc::new(service_over(&fake));
            fake.delay_writes(TRY);
            fake.busy_times(2);
            let (set, mut far) = stream();
            for body in set_bodies(b"after a failed removal") {
                far.to_task.send(body).expect("send");
            }
            let task = Arc::clone(&service);
            let setting = tokio::spawn(async move { task.serve(set, peer()).await });
            assert!(
                eventually(|| fake.write_calls() == 1).await,
                "the first try runs"
            );
            let (removed, at_removal, waited) = revoke_on_a_thread(&service, &fake, answer).await;
            assert_eq!(removed, answer);
            assert_eq!(at_removal, 1, "the removal comes after one try");
            assert!(
                waited < TRY + TRY / 2,
                "the revoke waits for one try: {waited:?}"
            );
            let done = next_sent(&mut far.from_task, Duration::from_secs(5)).await;
            assert!(
                matches!(done, Some(Event::Sent(ClipMsg::ClipDone { .. }))),
                "the set writes after {answer:?}: {done:?}"
            );
            assert_eq!(fake.write_calls(), 3, "three tries");
            assert_eq!(fake.writes(), 1, "the third try lands");
            assert_eq!(
                fake.item().text.as_deref(),
                Some(&b"after a failed removal"[..])
            );
            drop(far.to_task);
            tokio::time::timeout(Duration::from_secs(5), setting)
                .await
                .expect("the set ends")
                .expect("the set ends cleanly");
        }
    }

    /// A mark of a revoke between a busy try and the next try stops that
    /// try. A watch of the Controller registers first, and a hold stops
    /// its first hand-over under its lock. A set then writes, and the
    /// platform answers busy twice. A hold stops the second hand-over of
    /// the set before its lock. That stop comes after the retry decision.
    /// It comes before the read of the retry gate and the platform call.
    /// A revoke then marks both streams and waits for the lock of the
    /// watch. After the release of the set no second try starts. After
    /// the release of the watch the removal runs. For a removal that gives
    /// false, the set makes two more tries, and the third try lands. The
    /// skipped try thus does not count. For a removal that gives true,
    /// the set reads the end code and nothing lands.
    ///
    /// Falsification: in `EndState::write_in_tries`, start each try with
    /// no read of the retry gate. Or read the gate before the hand-over
    /// takes the lock. The second try then starts during the mark, and
    /// the case goes RED. Answer busy when a try finds the mark. The set
    /// then reads `clipboard_busy`, and the case goes RED. Count the
    /// skipped try as a try. The third try then never runs, and the case
    /// goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_mark_before_a_busy_retry_stops_that_try() {
        for answer in [Ok::<bool, ()>(false), Ok(true)] {
            let fake = Arc::new(MemoryPlatform::new());
            fake.put(Snapshot {
                text: Some(b"kept".to_vec()),
                ..Snapshot::default()
            });
            let service = Arc::new(service_over(&fake));
            let watch_hold = service.hold_hand_over_for_test(0, HandOverStop::UnderTheLock);
            let (watch, watch_far) = stream();
            watch_far.to_task.send(watch_request()).expect("send");
            let task = Arc::clone(&service);
            let watching = tokio::spawn(async move { task.serve(watch, peer()).await });
            assert!(
                eventually(|| watch_hold.is_reached()).await,
                "the watch stops at its first hand-over"
            );
            // The first hand-over of the set is its first try.
            let retry_hold = service.hold_hand_over_for_test(1, HandOverStop::BeforeTheCheck);
            fake.busy_times(2);
            let (set, mut set_far) = stream();
            for body in set_bodies(b"after the mark") {
                set_far.to_task.send(body).expect("send");
            }
            let task = Arc::clone(&service);
            let setting = tokio::spawn(async move { task.serve(set, peer()).await });
            assert!(
                eventually(|| retry_hold.is_reached()).await,
                "the actor stops before the second try"
            );
            assert_eq!(fake.write_calls(), 1, "one busy try");
            assert_eq!(fake.writes(), 0, "nothing landed");
            let set_end = service
                .streams
                .lock()
                .expect("the list")
                .last()
                .map(|entry| Arc::clone(&entry.end))
                .expect("the set stands in the list");
            let revoke = {
                let service = Arc::clone(&service);
                let fake = Arc::clone(&fake);
                std::thread::spawn(move || {
                    let mut at_removal = None;
                    let removed = service.end_streams_with_removal(&peer().id, || {
                        at_removal = Some(fake.write_calls());
                        answer
                    });
                    (removed, at_removal)
                })
            };
            assert!(
                eventually(|| set_end.gate.is_marked()).await,
                "the revoke marks the set"
            );
            retry_hold.release();
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(fake.write_calls(), 1, "no second try starts");
            assert!(!revoke.is_finished(), "the revoke waits for the watch");
            watch_hold.release();
            let (removed, at_removal) = tokio::task::spawn_blocking(move || revoke.join())
                .await
                .expect("the join task ends")
                .expect("the revoke thread ends");
            assert_eq!(removed, answer);
            assert_eq!(at_removal, Some(1), "the removal comes before a second try");
            let events = sent_until_the_end(&mut set_far).await;
            if answer == Ok(true) {
                assert_eq!(events, [revoke_end()], "the set ends with the end code");
                assert_eq!(fake.write_calls(), 1, "no further try");
                assert_eq!(fake.writes(), 0, "nothing lands");
                assert_eq!(fake.item().text.as_deref(), Some(&b"kept"[..]));
            } else {
                assert!(
                    matches!(events.first(), Some(Event::Sent(ClipMsg::ClipDone { .. }))),
                    "the set writes after the clear: {events:?}"
                );
                assert_eq!(
                    fake.write_calls(),
                    3,
                    "the skipped try does not count: two more tries run after the clear"
                );
                assert_eq!(fake.item().text.as_deref(), Some(&b"after the mark"[..]));
            }
            drop(set_far.to_task);
            drop(watch_far.to_task);
            for serving in [setting, watching] {
                tokio::time::timeout(Duration::from_secs(5), serving)
                    .await
                    .expect("the task ends")
                    .expect("the task ends cleanly");
            }
        }
    }

    /// A panic in the removal clears the mark of the revoke. A set of the
    /// Controller stands during the panic. Its later write still makes
    /// its tries: the platform answers busy once, and the second try
    /// lands.
    ///
    /// Falsification: in `end_streams_with_removal`, clear the mark with
    /// a call after the removal in place of the drop of `PendingMark`.
    /// The mark then stays after the panic, the write waits, and the case
    /// goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_panic_in_the_removal_clears_the_mark() {
        let fake = Arc::new(MemoryPlatform::new());
        fake.put(Snapshot {
            text: Some(b"kept".to_vec()),
            ..Snapshot::default()
        });
        let service = Arc::new(service_over(&fake));
        let (set, mut set_far) = stream();
        let mut bodies = set_bodies(b"after a panic");
        let set_end = bodies.pop().expect("the end of the set");
        for body in bodies {
            set_far.to_task.send(body).expect("send");
        }
        let task = Arc::clone(&service);
        let setting = tokio::spawn(async move { task.serve(set, peer()).await });
        assert_eq!(credits(&mut set_far, 2).await, []);
        assert!(
            eventually(|| service.streams.lock().is_ok_and(|list| list.len() == 1)).await,
            "the set stands in the list"
        );
        let end = service
            .streams
            .lock()
            .expect("the list")
            .last()
            .map(|entry| Arc::clone(&entry.end))
            .expect("the set stands in the list");
        let panicking = Arc::clone(&service);
        let panicked = std::thread::spawn(move || {
            let _ = panicking.end_streams_with_removal(&peer().id, || -> Result<bool, ()> {
                panic!("the removal panics")
            });
        })
        .join();
        assert!(panicked.is_err(), "the removal panicked");
        assert!(!end.gate.is_marked(), "the panic clears the mark");
        fake.busy_times(1);
        let writes = fake.write_calls();
        set_far.to_task.send(set_end).expect("send");
        let done = next_sent(&mut set_far.from_task, Duration::from_secs(5)).await;
        assert!(
            matches!(done, Some(Event::Sent(ClipMsg::ClipDone { .. }))),
            "the set writes: {done:?}"
        );
        assert_eq!(fake.write_calls(), writes + 2, "the busy try runs again");
        drop(set_far.to_task);
        tokio::time::timeout(Duration::from_secs(5), setting)
            .await
            .expect("the set ends")
            .expect("the set ends cleanly");
    }
}
