//! The change hub and the watch task of the Service.
//!
//! A watch follows the state of one read command. Every state source of
//! the Service publishes one change event per mutation into the hub,
//! under the lock that guards the mutation. The hub gives every event one
//! Service-wide sequence number. A watch task subscribes to the sources of
//! its command first and reads the snapshot after that. It then maps every
//! later event to one change update. The Service polls nothing for a
//! watch.
//!
//! The queue of a watch is bounded. A client that reads slowly holds its
//! own watch and nothing else. At the bound the Service ends that watch
//! with the lag code, so no event is dropped in silence.

use crate::network::local_status::LocalProbe;
use crate::process::registry::HolderEntry;
use crate::{Daemon, router};
use lptr_cap_agent::records::SessionRecord;
use lptr_identity::DeviceId;
use lptr_ipc::*;
use lptr_secure::session::SessionTable;
use lptr_transport::DiscoveredPoint;
use lptr_transport::stack::OverlayPeer;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::Notify;

// ---------------------------------------------------------------------------
// Sources and events
// ---------------------------------------------------------------------------

/// The number of state sources.
const SOURCE_COUNT: usize = 10;

/// One state source of the Service.
///
/// A watch subscribes to the sources of its command. The queue of the
/// watch then takes the events of those sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The Session table: the open Sessions and the draining ones.
    Sessions,
    /// The link manager: the open link requests.
    Links,
    /// The trust store: the records of the linked Points.
    Trust,
    /// The discovery cache.
    Discovery,
    /// The advertising flag. It has its own lock, so it is its own
    /// source.
    Advertising,
    /// The holder mirror: the terminal sessions and the exec children.
    Mirror,
    /// The network registry: the state of each overlay profile and the
    /// reading of the host interfaces.
    Network,
    /// The address hints of the overlay paths.
    Hints,
    /// The peers that the overlay nodes report.
    Peers,
    /// The records of the Agent sessions.
    AgentSessions,
}

impl Source {
    /// Every source, in the order of [`Source::index`].
    pub const ALL: [Source; SOURCE_COUNT] = [
        Source::Sessions,
        Source::Links,
        Source::Trust,
        Source::Discovery,
        Source::Advertising,
        Source::Mirror,
        Source::Network,
        Source::Hints,
        Source::Peers,
        Source::AgentSessions,
    ];

    /// The index of this source in the per-source arrays.
    fn index(self) -> usize {
        match self {
            Source::Sessions => 0,
            Source::Links => 1,
            Source::Trust => 2,
            Source::Discovery => 3,
            Source::Advertising => 4,
            Source::Mirror => 5,
            Source::Network => 6,
            Source::Hints => 7,
            Source::Peers => 8,
            Source::AgentSessions => 9,
        }
    }
}

/// The public facts of one link request that an event carries.
pub use lptr_trust::link::RequestFacts;

/// The facts of one trust record that an event carries.
pub use lptr_trust::store::RecordFacts;

/// The path of one Session: its network and its address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionPath {
    /// The overlay profile of the Session. `None` names the local path.
    pub profile: Option<String>,
    /// The address and the port that the Session reached, when known.
    pub addr: Option<(String, u16)>,
}

impl SessionPath {
    /// Read the path of one Session.
    pub fn of(session: &lptr_secure::session::Session) -> Self {
        Self {
            profile: session.connected_profile().map(str::to_string),
            addr: session
                .connected_addr()
                .map(|(addr, port)| (addr.to_string(), port)),
        }
    }
}

/// One route hint of a Point: an overlay profile, an address, a port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HintRow {
    /// The overlay profile ID.
    pub profile: String,
    /// The overlay address.
    pub address: String,
    /// The port.
    pub port: u16,
}

/// One change of one state source.
///
/// A source publishes one change per mutation, with the values after
/// the mutation. A view applies the change to its own copy of the
/// state.
#[derive(Debug, Clone)]
pub enum Change {
    /// The slots of one peer in the Session table changed.
    Session {
        /// The peer of the Session.
        peer: DeviceId,
        /// The path of the active Session of the peer, when one is open.
        active: Option<SessionPath>,
        /// The path of the draining Session of the peer, when one drains.
        draining: Option<SessionPath>,
        /// The last measured latency of the active Session, in
        /// microseconds.
        latency_us: Option<u64>,
    },
    /// A link request entered a slot of the link manager.
    RequestAdded(RequestFacts),
    /// A link request changed its state and keeps its slot.
    RequestUpdated(RequestFacts),
    /// A link request left its slot: its state is terminal.
    RequestRemoved(RequestFacts),
    /// The trust store wrote one record with these facts.
    RecordWritten(RecordFacts),
    /// The trust store removed the record of one Point.
    RecordRemoved(DeviceId),
    /// The discovery cache holds one Point with these values.
    PointSeen(DiscoveredPoint),
    /// The discovery cache dropped one Point.
    PointGone(DeviceId),
    /// The advertising flag changed.
    Advertising(bool),
    /// The holder mirror holds one entry with these values.
    MirrorAdded(HolderEntry),
    /// The holder mirror dropped one entry.
    MirrorRemoved(String),
    /// The holder mirror holds exactly these entries.
    MirrorReplaced(Vec<HolderEntry>),
    /// The start of a feed found the session holder in a new state.
    HolderState(lptr_cap_terminal::session_msg::HolderState),
    /// A stop of one mirror entry started or ended. While it runs, the
    /// row of the entry shows the `ending` state.
    MirrorStopping {
        /// The registry ID of the entry.
        id: String,
        /// Whether the stop runs now.
        ending: bool,
    },
    /// The network registry set the state of one overlay profile.
    ProfileState {
        /// The profile ID.
        id: String,
        /// The state word of the profile.
        state: String,
    },
    /// One overlay profile left the network registry.
    ProfileRemoved {
        /// The profile ID.
        id: String,
    },
    /// The network registry took a new reading of the host interfaces.
    LocalInterface(LocalProbe),
    /// The follower of the host interfaces failed. Every `network local`
    /// watch then ends with the lag end, because it cannot show each
    /// change.
    LocalLagged,
    /// The route hints of one Point after a write, in the order of the
    /// hint store.
    Hints {
        /// The full Device ID of the Point.
        device: String,
        /// Every hint of the Point.
        hints: Vec<HintRow>,
    },
    /// The node of one overlay profile reported its peers and its state.
    OverlayPeers {
        /// The profile ID.
        profile: String,
        /// The state word of the node.
        state: String,
        /// The peers of the node.
        peers: Vec<OverlayPeer>,
    },
    /// The record file of the Agent sessions holds exactly these
    /// records, in the order of creation.
    AgentRecords(Vec<SessionRecord>),
}

impl Change {
    /// The source that published this change.
    pub fn source(&self) -> Source {
        match self {
            Change::Session { .. } => Source::Sessions,
            Change::RequestAdded(_) | Change::RequestUpdated(_) | Change::RequestRemoved(_) => {
                Source::Links
            }
            Change::RecordWritten(_) | Change::RecordRemoved(_) => Source::Trust,
            Change::PointSeen(_) | Change::PointGone(_) => Source::Discovery,
            Change::Advertising(_) => Source::Advertising,
            Change::MirrorAdded(_)
            | Change::MirrorRemoved(_)
            | Change::MirrorReplaced(_)
            | Change::MirrorStopping { .. }
            | Change::HolderState(_) => Source::Mirror,
            Change::ProfileState { .. }
            | Change::ProfileRemoved { .. }
            | Change::LocalInterface(_)
            | Change::LocalLagged => Source::Network,
            Change::Hints { .. } => Source::Hints,
            Change::OverlayPeers { .. } => Source::Peers,
            Change::AgentRecords(_) => Source::AgentSessions,
        }
    }
}

/// One change with its Service-wide sequence number.
#[derive(Debug, Clone)]
pub struct ChangeEvent {
    /// The sequence number. Higher numbers come later.
    pub seq: u64,
    /// The change.
    pub change: Change,
}

// ---------------------------------------------------------------------------
// The hub
// ---------------------------------------------------------------------------

/// The change hub: one bounded queue per watch and one sequence.
///
/// A publish takes the next sequence number under the hub lock. Under
/// the same lock it puts the event into the queue of each watch that
/// follows its source. Every queue thus holds its events in sequence
/// order. One queue serves all the sources of its watch, so the bound
/// counts the events of the whole watch.
pub struct ChangeHub {
    /// The last sequence number given.
    seq: AtomicU64,
    /// The queues of the watches. The lock also keeps the number order
    /// and the queue order equal.
    state: Mutex<HubState>,
    /// The number of events that the queue of one watch holds.
    capacity: usize,
    /// The number of watches that run now.
    open_watches: AtomicUsize,
}

/// The state behind the hub lock.
#[derive(Default)]
struct HubState {
    /// The queue of each subscription that lives.
    queues: Vec<Weak<WatchQueue>>,
    /// The sequence number of the last event of each source, indexed by
    /// [`Source::index`].
    last: [u64; SOURCE_COUNT],
}

impl std::fmt::Debug for ChangeHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangeHub")
            .field("seq", &self.sequence())
            .field("capacity", &self.capacity)
            .field("open_watches", &self.open_watches())
            .finish_non_exhaustive()
    }
}

impl Default for ChangeHub {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ChangeHub {
    /// Close every queue.
    ///
    /// The hub drops after its last holder. Every watch task holds the
    /// hub, so a running Service never reaches this end. At a Service
    /// stop the process exit closes the connection of each watch instead.
    fn drop(&mut self) {
        let state = self.state.get_mut().unwrap_or_else(PoisonError::into_inner);
        for queue in state.queues.drain(..).filter_map(|weak| weak.upgrade()) {
            queue.close();
        }
    }
}

impl ChangeHub {
    /// Create a hub whose watch queues hold [`WATCH_QUEUE_EVENTS`] events.
    pub fn new() -> Self {
        Self::with_queue(WATCH_QUEUE_EVENTS)
    }

    /// Create a hub whose watch queues hold `capacity` events each.
    ///
    /// A test lowers the bound with this constructor.
    pub fn with_queue(capacity: usize) -> Self {
        Self {
            seq: AtomicU64::new(0),
            state: Mutex::new(HubState::default()),
            capacity: capacity.max(1),
            open_watches: AtomicUsize::new(0),
        }
    }

    /// Publish one change and return its sequence number.
    ///
    /// The caller holds the lock of the source. The call never waits
    /// for a watch: a full queue marks that watch as lagged.
    pub fn publish(&self, change: Change) -> u64 {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let index = change.source().index();
        state.last[index] = seq;
        // A queue whose subscription ended goes away here. No queue
        // means no watch of this source, so the event goes nowhere.
        state.queues.retain(|weak| match weak.upgrade() {
            Some(queue) => {
                if queue.sources[index] {
                    queue.push(ChangeEvent {
                        seq,
                        change: change.clone(),
                    });
                }
                true
            }
            None => false,
        });
        seq
    }

    /// Publish the slots of one peer in the Session table.
    ///
    /// The caller holds the lock of the table and calls this after each
    /// change of the slots of `peer`.
    pub fn publish_session(&self, table: &SessionTable, peer: &DeviceId) -> u64 {
        let active = table.get(peer);
        self.publish(Change::Session {
            peer: peer.clone(),
            active: active.map(SessionPath::of),
            draining: table.draining(peer).map(SessionPath::of),
            latency_us: active
                .and_then(|session| session.mux().last_latency())
                .map(|latency| u64::try_from(latency.as_micros()).unwrap_or(u64::MAX)),
        })
    }

    /// The last sequence number given.
    ///
    /// A task can read a snapshot after this call. That snapshot holds
    /// every mutation whose event carries this number or a lower one.
    pub fn sequence(&self) -> u64 {
        self.seq.load(Ordering::SeqCst)
    }

    /// The sequence number of the last event of `source`, or 0.
    ///
    /// A caller holds the lock of the source. It then gets the number of
    /// the last mutation that its state read shows. A later mutation of
    /// the source waits for that lock, so its event gets a higher number.
    pub fn last_sequence(&self, source: Source) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last[source.index()]
    }

    /// Subscribe to the events of `sources`, in one bounded queue.
    pub fn subscribe(&self, sources: &[Source]) -> Subscription {
        let mut follows = [false; SOURCE_COUNT];
        for source in sources {
            follows[source.index()] = true;
        }
        let queue = Arc::new(WatchQueue {
            sources: follows,
            capacity: self.capacity,
            state: Mutex::new(QueueState::default()),
            wake: Notify::new(),
        });
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .queues
            .push(Arc::downgrade(&queue));
        Subscription { queue }
    }

    /// The number of subscriptions that live now.
    ///
    /// A watch task holds its subscription until the task ends. A closed
    /// connection ends the task, so its subscription goes with it.
    pub fn subscriptions(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .queues
            .iter()
            .filter(|queue| queue.strong_count() > 0)
            .count()
    }

    /// The number of watches that run now.
    pub fn open_watches(&self) -> usize {
        self.open_watches.load(Ordering::SeqCst)
    }

    /// Count one watch while the guard lives.
    fn open_watch(self: &Arc<Self>, cmd: &str) -> OpenWatch {
        let open = self.open_watches.fetch_add(1, Ordering::SeqCst) + 1;
        tracing::debug!(cmd, open, "watch opened");
        OpenWatch {
            hub: Arc::clone(self),
            cmd: cmd.to_string(),
        }
    }
}

/// One running watch in the count of the hub.
struct OpenWatch {
    /// The hub that counts.
    hub: Arc<ChangeHub>,
    /// The command of the watch, for the log line.
    cmd: String,
}

impl Drop for OpenWatch {
    fn drop(&mut self) {
        let open = self.hub.open_watches.fetch_sub(1, Ordering::SeqCst) - 1;
        tracing::debug!(cmd = %self.cmd, open, "watch released");
    }
}

/// Why a subscription ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscriptionEnd {
    /// The queue of the watch was full. Events were lost.
    Lagged,
    /// The hub is gone. Only a hub with no watch task drops, so a test
    /// reaches this end and a running Service does not.
    Closed,
}

/// The bounded queue of one watch.
///
/// The hub fills it under the hub lock. The watch task empties it. The
/// lock of the queue is a leaf lock: no call takes another lock under
/// it.
struct WatchQueue {
    /// Whether the watch follows each source, indexed by [`Source::index`].
    sources: [bool; SOURCE_COUNT],
    /// The number of events that the queue holds at most.
    capacity: usize,
    /// The events and the end marks.
    state: Mutex<QueueState>,
    /// The wake-up of the watch task after a push or a close.
    wake: Notify,
}

/// The events of one queue and its end marks.
#[derive(Default)]
struct QueueState {
    /// The events not yet read, in sequence order.
    events: VecDeque<ChangeEvent>,
    /// The queue was full at a push. The watch ends with the lag end.
    lagged: bool,
    /// The hub is gone. See [`SubscriptionEnd::Closed`].
    closed: bool,
}

impl WatchQueue {
    /// Lock the state of the queue.
    ///
    /// A poisoned lock means a panic while a call held it. The state
    /// holds plain data, so the queue stays usable.
    fn lock(&self) -> std::sync::MutexGuard<'_, QueueState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Put one event at the end of the queue, or mark the lag.
    ///
    /// A full queue drops its events and marks the lag. The watch then
    /// ends at its next read. No later event enters a lagged queue.
    fn push(&self, event: ChangeEvent) {
        {
            let mut state = self.lock();
            if state.lagged || state.closed {
                return;
            }
            if state.events.len() >= self.capacity {
                state.lagged = true;
                state.events.clear();
            } else {
                state.events.push_back(event);
            }
        }
        self.wake.notify_one();
    }

    /// Mark the end of the hub.
    fn close(&self) {
        self.lock().closed = true;
        self.wake.notify_one();
    }
}

/// The bounded queue of one watch, merged over its sources.
pub struct Subscription {
    /// The queue that the hub fills.
    queue: Arc<WatchQueue>,
}

impl Subscription {
    /// Read the next event in sequence order.
    ///
    /// The call waits for one event. A lagged queue ends the watch at
    /// once. A closed hub still gives every event of the queue, in
    /// order, and ends after the last one.
    pub async fn next(&mut self) -> Result<ChangeEvent, SubscriptionEnd> {
        loop {
            {
                let mut state = self.queue.lock();
                if state.lagged {
                    return Err(SubscriptionEnd::Lagged);
                }
                if let Some(event) = state.events.pop_front() {
                    return Ok(event);
                }
                if state.closed {
                    return Err(SubscriptionEnd::Closed);
                }
            }
            // A push after the check above stores one wake-up, so this
            // wait misses no event.
            self.queue.wake.notified().await;
        }
    }

    /// Whether the subscription follows `source`.
    pub fn follows(&self, source: Source) -> bool {
        self.queue.sources[source.index()]
    }
}

/// The events that a snapshot shows already, per source.
///
/// A snapshot read takes one source lock at a time. Under each lock it
/// reads the state and then records the last sequence number of that
/// source. An event of the source at or below that number is in the
/// snapshot. An event above it came after the read. The watch skips the
/// first kind and applies the second.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotMarks {
    /// The mark of each source, indexed by [`Source::index`].
    marks: [u64; SOURCE_COUNT],
}

impl SnapshotMarks {
    /// Marks that cover every event up to `floor` in every source.
    ///
    /// The floor is the hub sequence before the snapshot read starts. A
    /// state read after that point shows every event up to the floor.
    pub fn new(floor: u64) -> Self {
        Self {
            marks: [floor; SOURCE_COUNT],
        }
    }

    /// Record that the snapshot shows every event of `source` so far.
    ///
    /// Call this under the lock of the source, right after its state
    /// read.
    pub fn record(&mut self, hub: &ChangeHub, source: Source) {
        self.record_sequence(source, hub.last_sequence(source));
    }

    /// Record that the snapshot shows every event of `source` up to
    /// `sequence`.
    ///
    /// A read on another thread takes the sequence number under the lock
    /// of the source. It gives the number to this call.
    pub fn record_sequence(&mut self, source: Source, sequence: u64) {
        let mark = &mut self.marks[source.index()];
        *mark = (*mark).max(sequence);
    }

    /// Whether the snapshot shows `event` already.
    pub fn covers(&self, event: &ChangeEvent) -> bool {
        event.seq <= self.marks[event.change.source().index()]
    }
}

/// The route hints of one Point, in the order of the hint store.
pub(crate) fn hint_rows(store: &crate::network::hints::HintStore, device: &str) -> Vec<HintRow> {
    store
        .hints_for_device(device)
        .into_iter()
        .map(|(profile, hint)| HintRow {
            profile: profile.to_string(),
            address: hint.address.clone(),
            port: hint.port,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// The sinks of the sources
// ---------------------------------------------------------------------------

/// Connect the trust store, the link manager, the discovery cache, and
/// the network registry to the hub.
///
/// Each source then publishes one change per mutation under its own
/// lock. A poisoned lock leaves its source without a sink: that source
/// serves no request any more.
pub(crate) fn install_sinks(
    hub: &Arc<ChangeHub>,
    trust: &Mutex<lptr_trust::store::TrustStore>,
    links: &Mutex<lptr_trust::link::LinkManager>,
    cache: &Mutex<lptr_transport::dnssd::DiscoveryCache>,
    registry: &Mutex<crate::network::registry::Registry>,
) {
    use lptr_trust::link::{LinkEvent, LinkSink};
    use lptr_trust::store::{StoreEvent, StoreSink};
    if let Ok(mut store) = trust.lock() {
        let hub = Arc::clone(hub);
        store.set_sink(StoreSink::new(move |event| {
            hub.publish(match event {
                StoreEvent::Written(record) => Change::RecordWritten(record),
                StoreEvent::Removed(id) => Change::RecordRemoved(id),
            });
        }));
    }
    if let Ok(mut manager) = links.lock() {
        let hub = Arc::clone(hub);
        manager.set_sink(LinkSink::new(move |event| {
            hub.publish(match event {
                LinkEvent::Added(facts) => Change::RequestAdded(facts),
                LinkEvent::Updated(facts) => Change::RequestUpdated(facts),
                LinkEvent::Removed(facts) => Change::RequestRemoved(facts),
            });
        }));
    }
    if let Ok(mut cache) = cache.lock() {
        let hub = Arc::clone(hub);
        cache.set_sink(lptr_transport::dnssd::CacheSink::new(
            move |event| match event {
                lptr_transport::DiscoveryEvent::Found(point) => {
                    hub.publish(Change::PointSeen(point));
                }
                lptr_transport::DiscoveryEvent::Lost(id) => {
                    hub.publish(Change::PointGone(id));
                }
                lptr_transport::DiscoveryEvent::BackendError(_) => {}
            },
        ));
    }
    if let Ok(mut registry) = registry.lock() {
        use crate::network::registry::{RegistryEvent, RegistrySink};
        let hub = Arc::clone(hub);
        registry.set_sink(RegistrySink::new(move |event| {
            hub.publish(match event {
                RegistryEvent::LocalRefreshed(probe) => Change::LocalInterface(probe),
                RegistryEvent::ProfileState { id, state } => Change::ProfileState { id, state },
                RegistryEvent::ProfileRemoved { id } => Change::ProfileRemoved { id },
            });
        }));
    }
}

// ---------------------------------------------------------------------------
// Views
// ---------------------------------------------------------------------------

/// The future of a snapshot read.
pub type SnapshotFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>, ServerMsg>> + Send + 'a>>;

/// The view of one command: its sources, its snapshot, and its changes.
///
/// The watch task subscribes to [`WatchView::sources`] first and reads
/// the snapshot after that. It then gives every later event to
/// [`WatchView::apply`]. The view keeps the state that its lines need and
/// returns one change body per line.
pub trait WatchView: Send {
    /// The sources that the view follows.
    fn sources(&self) -> &'static [Source];

    /// Whether the task refreshes the holder mirror before the snapshot.
    ///
    /// The one-final handlers of `status` and `process list` do the
    /// same, so the snapshot reflects the holder after a restart.
    fn refresh_mirror_first(&self) -> bool {
        false
    }

    /// Read the snapshot and keep the state behind it.
    ///
    /// The read records the mark of each followed source in `marks`. It
    /// does so under the lock of the source, right after its state read. The
    /// answer is the encoded result body of the command. An error final
    /// ends the watch before the snapshot, with the code of the command.
    fn snapshot<'a>(
        &'a mut self,
        daemon: &'a Arc<Daemon>,
        marks: &'a mut SnapshotMarks,
    ) -> SnapshotFuture<'a>;

    /// Apply one change and return the lines that it makes.
    ///
    /// An error ends the watch with that error final: the change took
    /// the object of the watch away.
    fn apply(&mut self, change: &Change) -> Result<Vec<ChangeBody>, ServerMsg>;
}

/// The sets behind the counts of the status overview.
///
/// The one-shot `status` and the `status` watch read the same sets. A
/// count of the overview is a function of the sets alone. An event
/// changes one set. The counts of a watch thus follow every mutation. An
/// event applied twice changes nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatusSets {
    /// The linked Points with their markers: control link, grant.
    records: HashMap<DeviceId, (bool, bool)>,
    /// The Points with an active Session.
    sessions: HashSet<DeviceId>,
    /// The Points in the discovery cache.
    discovered: HashSet<DeviceId>,
    /// The open link requests, keyed by inbound flag and ID.
    requests: HashSet<(bool, String)>,
    /// The IDs of the rows of `process list`.
    processes: HashSet<String>,
    /// Whether the Service advertises its presence.
    advertising: bool,
}

/// The counts of the status overview that a watch reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StatusCounts {
    /// The link counts: control, grant, online.
    links: (usize, usize, usize),
    /// The open link requests.
    pending: usize,
    /// The active Sessions.
    sessions: usize,
    /// The rows of `process list`.
    processes: usize,
    /// The advertising flag.
    advertising: bool,
}

impl StatusSets {
    /// Read the sets from the sources of the Service.
    ///
    /// The read takes one source lock at a time. A poisoned lock gives an
    /// empty set, as the one-shot counts did before.
    pub fn read(daemon: &Daemon) -> Self {
        Self::read_marked(daemon, &mut SnapshotMarks::new(0))
    }

    /// Read the sets and record the mark of each source in `marks`.
    ///
    /// Each mark comes under the lock of its source, right after the
    /// state read of that source.
    pub fn read_marked(daemon: &Daemon, marks: &mut SnapshotMarks) -> Self {
        let hub = daemon.changes();
        let mut sets = Self::default();
        if let Ok(store) = daemon.trust_store().lock() {
            sets.records = store
                .peers()
                .map(|record| {
                    let markers = (
                        record.control_link.is_some(),
                        record.control_grant.is_some(),
                    );
                    (record.device_id.clone(), markers)
                })
                .collect();
            marks.record(hub, Source::Trust);
        }
        if let Ok(table) = daemon.sessions().lock() {
            sets.sessions = table.iter().map(|session| session.peer().clone()).collect();
            marks.record(hub, Source::Sessions);
        }
        if let Ok(cache) = daemon.discovery_cache().lock() {
            sets.discovered = cache
                .all()
                .into_iter()
                .map(|point| point.device_id)
                .collect();
            marks.record(hub, Source::Discovery);
        }
        if let Ok(manager) = daemon.link_manager().lock() {
            sets.requests = manager
                .open_request_facts()
                .into_iter()
                .map(|facts| request_key(&facts))
                .collect();
            marks.record(hub, Source::Links);
        }
        sets.processes = daemon
            .processes()
            .row_ids_then(|| marks.record(hub, Source::Mirror))
            .into_iter()
            .collect();
        if let Ok(advertising) = daemon.advertising().lock() {
            sets.advertising = *advertising;
            marks.record(hub, Source::Advertising);
        }
        sets
    }

    /// The link counts per direction and the online Points.
    ///
    /// A Point with both markers counts in both directions. A linked
    /// Point is online with an active Session or a discovery entry.
    pub fn links(&self) -> StatusLinks {
        let mut links = StatusLinks {
            control: 0,
            grant: 0,
            online: 0,
        };
        for (id, (control, grant)) in &self.records {
            links.control += usize::from(*control);
            links.grant += usize::from(*grant);
            if self.sessions.contains(id) || self.discovered.contains(id) {
                links.online += 1;
            }
        }
        links
    }

    /// The number of open link requests of both directions.
    pub fn pending(&self) -> usize {
        self.requests.len()
    }

    /// The number of active Sessions.
    pub fn sessions(&self) -> usize {
        self.sessions.len()
    }

    /// The number of rows of `process list`.
    pub fn processes(&self) -> usize {
        self.processes.len()
    }

    /// Whether the Service advertises its presence.
    pub fn advertising(&self) -> bool {
        self.advertising
    }

    /// The counts that a watch compares.
    fn counts(&self) -> StatusCounts {
        let links = self.links();
        StatusCounts {
            links: (links.control, links.grant, links.online),
            pending: self.pending(),
            sessions: self.sessions(),
            processes: self.processes(),
            advertising: self.advertising,
        }
    }

    /// Apply one change to the sets.
    pub fn apply(&mut self, change: &Change) {
        match change {
            Change::Session { peer, active, .. } => {
                if active.is_some() {
                    self.sessions.insert(peer.clone());
                } else {
                    self.sessions.remove(peer);
                }
            }
            Change::RequestAdded(facts) | Change::RequestUpdated(facts) => {
                if facts.is_open() {
                    self.requests.insert(request_key(facts));
                } else {
                    self.requests.remove(&request_key(facts));
                }
            }
            Change::RequestRemoved(facts) => {
                self.requests.remove(&request_key(facts));
            }
            Change::RecordWritten(facts) => {
                let markers = (facts.control_since.is_some(), facts.granted_at.is_some());
                self.records.insert(facts.device_id.clone(), markers);
            }
            Change::RecordRemoved(id) => {
                self.records.remove(id);
            }
            Change::PointSeen(point) => {
                self.discovered.insert(point.device_id.clone());
            }
            Change::PointGone(id) => {
                self.discovered.remove(id);
            }
            Change::Advertising(on) => self.advertising = *on,
            Change::MirrorAdded(entry) => {
                self.processes.insert(entry.id.clone());
            }
            Change::MirrorRemoved(id) => {
                self.processes.remove(id);
            }
            Change::MirrorReplaced(entries) => {
                self.processes = entries.iter().map(|entry| entry.id.clone()).collect();
            }
            // The overview counts no stop mark, no holder state, no
            // network state, and no route hint. It counts an Agent
            // session by its mirror entry, not by its record.
            Change::MirrorStopping { .. }
            | Change::HolderState(_)
            | Change::ProfileState { .. }
            | Change::ProfileRemoved { .. }
            | Change::LocalInterface(_)
            | Change::LocalLagged
            | Change::Hints { .. }
            | Change::OverlayPeers { .. }
            | Change::AgentRecords(_) => {}
        }
    }
}

/// The key of one request in the status sets.
fn request_key(facts: &RequestFacts) -> (bool, String) {
    (
        facts.direction == lptr_trust::link::Direction::Inbound,
        facts.id.clone(),
    )
}

/// The view of `status`: the sets behind the counts and the field diff.
///
/// The view reports the five fields that follow a source: `links`,
/// `requests`, `sessions`, `processes`, and `discovery`. `point` and
/// `service` change no line. The identity stays for the life of the
/// Service, and the uptime is a clock.
#[derive(Debug, Default)]
pub struct StatusView {
    /// The sets of the last applied state.
    sets: StatusSets,
}

impl StatusView {
    /// The field lines between two counts, in the key order of the
    /// snapshot.
    fn diff(before: StatusCounts, after: StatusCounts, sets: &StatusSets) -> Vec<ChangeBody> {
        let mut lines = Vec::new();
        if before.links != after.links {
            lines.extend(field("links", &sets.links()));
        }
        if before.pending != after.pending {
            let requests = StatusRequests {
                pending: after.pending,
            };
            lines.extend(field("requests", &requests));
        }
        if before.sessions != after.sessions {
            lines.extend(field("sessions", &after.sessions));
        }
        if before.processes != after.processes {
            lines.extend(field("processes", &after.processes));
        }
        if before.advertising != after.advertising {
            let discovery = StatusDiscovery {
                advertising: after.advertising,
            };
            lines.extend(field("discovery", &discovery));
        }
        lines
    }
}

/// One field change body, or nothing when the value does not encode.
fn field<T: serde::Serialize>(name: &str, value: &T) -> Option<ChangeBody> {
    match encode_body(value) {
        Ok(value) => Some(ChangeBody::Field {
            field: name.to_string(),
            value,
        }),
        Err(error) => {
            lptr_log::emit!(
                lptr_log::catalog::WATCH_FIELD_UNENCODABLE,
                field = name,
                error = error
            );
            None
        }
    }
}

impl WatchView for StatusView {
    fn sources(&self) -> &'static [Source] {
        &[
            Source::Sessions,
            Source::Links,
            Source::Trust,
            Source::Discovery,
            Source::Advertising,
            Source::Mirror,
        ]
    }

    fn refresh_mirror_first(&self) -> bool {
        true
    }

    fn snapshot<'a>(
        &'a mut self,
        daemon: &'a Arc<Daemon>,
        marks: &'a mut SnapshotMarks,
    ) -> SnapshotFuture<'a> {
        Box::pin(async move {
            self.sets = StatusSets::read_marked(daemon, marks);
            let result = daemon.status_from(&self.sets);
            encode_body(&result)
                .map_err(|error| ServerMsg::err(router::internal_ipc_error(&error.to_string())))
        })
    }

    fn apply(&mut self, change: &Change) -> Result<Vec<ChangeBody>, ServerMsg> {
        let before = self.sets.counts();
        self.sets.apply(change);
        let after = self.sets.counts();
        Ok(Self::diff(before, after, &self.sets))
    }
}

// ---------------------------------------------------------------------------
// The row lines of the list views
// ---------------------------------------------------------------------------

/// One row of a list watch.
///
/// The key names the row across its changes. A row with a new key is
/// `added`. A row whose key went away is `removed`. A row whose values
/// changed under one key is `updated`.
pub(crate) trait WatchRow: serde::Serialize {
    /// The values that name the row.
    type Key: PartialEq;

    /// The key of this row.
    fn key(&self) -> Self::Key;

    /// Whether a line reports the change from `before` to this row.
    fn changed_from(&self, before: &Self) -> bool;
}

impl WatchRow for PathInfo {
    type Key = (String, String, u16);

    fn key(&self) -> Self::Key {
        (self.network.clone(), self.address.clone(), self.port)
    }

    fn changed_from(&self, before: &Self) -> bool {
        self != before
    }
}

impl WatchRow for ControlledPointInfo {
    type Key = String;

    fn key(&self) -> Self::Key {
        self.short_id.clone()
    }

    fn changed_from(&self, before: &Self) -> bool {
        self != before
    }
}

impl WatchRow for GrantedPointInfo {
    type Key = String;

    fn key(&self) -> Self::Key {
        self.short_id.clone()
    }

    fn changed_from(&self, before: &Self) -> bool {
        self != before
    }
}

impl WatchRow for GrantRequestInfo {
    type Key = String;

    fn key(&self) -> Self::Key {
        self.id.clone()
    }

    /// The seconds left in the window are a clock, so they change no
    /// line. The row of a line carries their value at the event.
    fn changed_from(&self, before: &Self) -> bool {
        self.peer_short_id != before.peer_short_id
            || self.peer_name != before.peer_name
            || self.kind != before.kind
    }
}

impl WatchRow for ProcessInfo {
    type Key = String;

    fn key(&self) -> Self::Key {
        self.id.clone()
    }

    fn changed_from(&self, before: &Self) -> bool {
        self != before
    }
}

impl WatchRow for TerminalSessionEntry {
    type Key = String;

    fn key(&self) -> Self::Key {
        self.id.clone()
    }

    fn changed_from(&self, before: &Self) -> bool {
        self != before
    }
}

impl WatchRow for AgentSessionEntry {
    type Key = String;

    fn key(&self) -> Self::Key {
        self.id.clone()
    }

    fn changed_from(&self, before: &Self) -> bool {
        self != before
    }
}

impl WatchRow for NetworkPeerRow {
    type Key = String;

    fn key(&self) -> Self::Key {
        self.address.clone()
    }

    /// The latency is a measurement, so a change of it alone changes no
    /// line. The row of a line carries its value at the event.
    fn changed_from(&self, before: &Self) -> bool {
        self.name != before.name
            || self.presence != before.presence
            || self.path != before.path
            || self.relay != before.relay
    }
}

/// One row change body, or nothing when the row does not encode.
fn row_line<R: serde::Serialize>(kind: ChangeKind, row: &R) -> Option<ChangeBody> {
    match encode_body(row) {
        Ok(row) => Some(ChangeBody::Row { kind, row }),
        Err(error) => {
            lptr_log::emit!(lptr_log::catalog::WATCH_ROW_UNENCODABLE, error = error);
            None
        }
    }
}

/// The row lines from one list of rows to the next.
///
/// The removed rows come first, in the order of the old list, with their
/// last values. The added and the updated rows follow, in the order of
/// the new list.
pub(crate) fn row_lines<R: WatchRow>(before: &[R], after: &[R]) -> Vec<ChangeBody> {
    let mut lines = Vec::new();
    for old in before {
        let key = old.key();
        if !after.iter().any(|row| row.key() == key) {
            lines.extend(row_line(ChangeKind::Removed, old));
        }
    }
    for row in after {
        let key = row.key();
        match before.iter().find(|old| old.key() == key) {
            None => lines.extend(row_line(ChangeKind::Added, row)),
            Some(old) if row.changed_from(old) => {
                lines.extend(row_line(ChangeKind::Updated, row));
            }
            Some(_) => {}
        }
    }
    lines
}

/// The internal error final of a poisoned source lock.
fn poisoned() -> ServerMsg {
    ServerMsg::err(router::internal_ipc_error("lock poisoned"))
}

/// The encoded result body of a snapshot, or the internal error final.
fn snapshot_body<T: serde::Serialize>(result: &T) -> Result<Vec<u8>, ServerMsg> {
    encode_body(result)
        .map_err(|error| ServerMsg::err(router::internal_ipc_error(&error.to_string())))
}

// ---------------------------------------------------------------------------
// The views of `control list` and `grant list`
// ---------------------------------------------------------------------------

/// The facts behind `control list` and `grant list`: the records, the
/// Points with an active Session, and the discovered Points.
#[derive(Debug, Default)]
pub(crate) struct LinkSets {
    /// The facts of each record.
    records: HashMap<DeviceId, RecordFacts>,
    /// The Points with an active Session.
    sessions: HashSet<DeviceId>,
    /// The Points in the discovery cache.
    discovered: HashSet<DeviceId>,
}

impl LinkSets {
    /// Read the sets and record the mark of each source.
    ///
    /// A poisoned trust lock gives the internal error, as the one-final
    /// handlers answer.
    fn read_marked(daemon: &Daemon, marks: &mut SnapshotMarks) -> Result<Self, ServerMsg> {
        let hub = daemon.changes();
        let mut sets = Self::default();
        {
            let store = daemon.trust_store().lock().map_err(|_| poisoned())?;
            sets.records = store
                .peers()
                .map(|record| (record.device_id.clone(), RecordFacts::of(record)))
                .collect();
            marks.record(hub, Source::Trust);
        }
        if let Ok(table) = daemon.sessions().lock() {
            sets.sessions = table.iter().map(|session| session.peer().clone()).collect();
            marks.record(hub, Source::Sessions);
        }
        if let Ok(cache) = daemon.discovery_cache().lock() {
            sets.discovered = cache
                .all()
                .into_iter()
                .map(|point| point.device_id)
                .collect();
            marks.record(hub, Source::Discovery);
        }
        Ok(sets)
    }

    /// Whether a Point has an active Session or a discovery entry.
    fn online(&self, id: &DeviceId) -> bool {
        self.sessions.contains(id) || self.discovered.contains(id)
    }

    /// The rows of one direction, before their online state.
    fn points(
        &self,
        of: fn(&RecordFacts) -> Option<router::MarkedPoint>,
    ) -> Vec<router::MarkedPoint> {
        self.records.values().filter_map(of).collect()
    }

    /// Apply one change. The answer is whether the change touched a set.
    fn apply(&mut self, change: &Change) -> bool {
        match change {
            Change::Session { peer, active, .. } => {
                if active.is_some() {
                    self.sessions.insert(peer.clone());
                } else {
                    self.sessions.remove(peer);
                }
            }
            Change::RecordWritten(facts) => {
                self.records.insert(facts.device_id.clone(), facts.clone());
            }
            Change::RecordRemoved(id) => {
                self.records.remove(id);
            }
            Change::PointSeen(point) => {
                self.discovered.insert(point.device_id.clone());
            }
            Change::PointGone(id) => {
                self.discovered.remove(id);
            }
            _ => return false,
        }
        true
    }
}

/// The rows of `control list` from the sets.
fn control_rows(sets: &LinkSets) -> Vec<ControlledPointInfo> {
    router::control_rows(sets.points(router::MarkedPoint::control_of), |id| {
        sets.online(id)
    })
}

/// The rows of `grant list` from the sets.
fn grant_rows(sets: &LinkSets) -> Vec<GrantedPointInfo> {
    router::grant_rows(sets.points(router::MarkedPoint::grant_of), |id| {
        sets.online(id)
    })
}

/// The view of `control list` or `grant list`.
///
/// The view keeps the sets behind the rows. Every event of a set builds
/// the rows again, and the difference gives the lines. A record write
/// gives `added` or `updated`, a removal `removed`. A Session or a
/// discovery entry changes the `online` value of a row.
struct LinkListView<R> {
    /// The facts behind the rows.
    sets: LinkSets,
    /// The rows of the last state.
    rows: Vec<R>,
    /// The rows of the command from the sets.
    rows_of: fn(&LinkSets) -> Vec<R>,
    /// The result body of the command from its rows.
    body_of: fn(Vec<R>) -> Result<Vec<u8>, ServerMsg>,
}

impl<R: WatchRow + Clone + Send> WatchView for LinkListView<R> {
    fn sources(&self) -> &'static [Source] {
        &[Source::Trust, Source::Sessions, Source::Discovery]
    }

    fn snapshot<'a>(
        &'a mut self,
        daemon: &'a Arc<Daemon>,
        marks: &'a mut SnapshotMarks,
    ) -> SnapshotFuture<'a> {
        Box::pin(async move {
            self.sets = LinkSets::read_marked(daemon, marks)?;
            self.rows = (self.rows_of)(&self.sets);
            (self.body_of)(self.rows.clone())
        })
    }

    fn apply(&mut self, change: &Change) -> Result<Vec<ChangeBody>, ServerMsg> {
        if !self.sets.apply(change) {
            return Ok(Vec::new());
        }
        let rows = (self.rows_of)(&self.sets);
        let lines = row_lines(&self.rows, &rows);
        self.rows = rows;
        Ok(lines)
    }
}

// ---------------------------------------------------------------------------
// The view of `grant requests`
// ---------------------------------------------------------------------------

/// The view of `grant requests`: the inbound requests that wait for an
/// answer.
///
/// A request is `added` at its arrival. It is `removed` at its answer,
/// its expiry, or its cancel: the request then leaves the pending state.
#[derive(Debug, Default)]
struct GrantRequestsView {
    /// The open requests of both directions, in the order of arrival.
    open: Vec<RequestFacts>,
    /// The rows of the last state.
    rows: Vec<GrantRequestInfo>,
}

impl WatchView for GrantRequestsView {
    fn sources(&self) -> &'static [Source] {
        &[Source::Links]
    }

    fn snapshot<'a>(
        &'a mut self,
        daemon: &'a Arc<Daemon>,
        marks: &'a mut SnapshotMarks,
    ) -> SnapshotFuture<'a> {
        Box::pin(async move {
            {
                let manager = daemon.link_manager().lock().map_err(|_| poisoned())?;
                self.open = manager.open_request_facts();
                marks.record(daemon.changes(), Source::Links);
            }
            self.rows = router::grant_request_rows(&self.open);
            snapshot_body(&GrantRequestsList {
                requests: self.rows.clone(),
            })
        })
    }

    fn apply(&mut self, change: &Change) -> Result<Vec<ChangeBody>, ServerMsg> {
        let facts = match change {
            Change::RequestAdded(facts)
            | Change::RequestUpdated(facts)
            | Change::RequestRemoved(facts) => facts,
            _ => return Ok(Vec::new()),
        };
        let key = request_key(facts);
        let removed = matches!(change, Change::RequestRemoved(_)) || !facts.is_open();
        match self.open.iter_mut().find(|open| request_key(open) == key) {
            Some(slot) if !removed => *slot = facts.clone(),
            Some(_) => self.open.retain(|open| request_key(open) != key),
            None if !removed => self.open.push(facts.clone()),
            None => {}
        }
        let rows = router::grant_request_rows(&self.open);
        let lines = row_lines(&self.rows, &rows);
        self.rows = rows;
        Ok(lines)
    }
}

// ---------------------------------------------------------------------------
// The view of `point paths`
// ---------------------------------------------------------------------------

/// The view of `point paths`: the paths of one linked Point.
///
/// The snapshot dials the Point once, as the one-final command does. A
/// change never dials and never sends a probe. Three sources give the
/// lines. The discovery cache gives the local row. The Session table
/// gives the active and draining marks and the latency. The route hints
/// give the overlay rows. The removal of the record of the Point ends the watch
/// with `no_link`.
struct PathsView {
    /// The params of the command, unchanged.
    params: Vec<u8>,
    /// The watched Point, resolved before the snapshot route.
    peer: Option<DeviceId>,
    /// The state behind the rows.
    model: router::PathsModel,
    /// The last measured latency of the active Session.
    latency: Option<u64>,
    /// The rows of the last state.
    rows: Vec<PathInfo>,
}

impl PathsView {
    /// A view of the command with these params.
    fn new(params: Vec<u8>) -> Self {
        Self {
            params,
            peer: None,
            model: router::PathsModel::default(),
            latency: None,
            rows: Vec::new(),
        }
    }

    /// Resolve the watched Point in the trust store and record its mark.
    ///
    /// The call runs before the route of the snapshot. A removal during
    /// the dial of the route thus gets a number above the mark. The watch
    /// then ends with `no_link`. A Point with no record ends the watch
    /// at once with `no_link`, as the one-shot command answers.
    fn resolve(
        &mut self,
        daemon: &Daemon,
        marks: &mut SnapshotMarks,
    ) -> Result<DeviceId, ServerMsg> {
        let params: PointParams = decode_body(&self.params).map_err(|_| invalid_params())?;
        if let Some(error) = router::validate_point_prefix(&params.point) {
            return Err(ServerMsg::err(error));
        }
        let store = daemon.trust_store().lock().map_err(|_| poisoned())?;
        let known: Vec<DeviceId> = store.peers().map(|p| p.device_id.clone()).collect();
        let peer = DeviceId::resolve_prefix(&params.point, &known)
            .ok()
            .and_then(|index| known.get(index).cloned())
            .ok_or_else(no_link)?;
        self.peer = Some(peer.clone());
        marks.record(daemon.changes(), Source::Trust);
        Ok(peer)
    }

    /// Apply one change to the state of the watched Point.
    ///
    /// The answer is whether the change touched the state.
    fn apply_to_model(&mut self, peer: &DeviceId, change: &Change) -> bool {
        match change {
            Change::Session {
                peer: changed,
                active,
                draining,
                latency_us,
            } if changed == peer => {
                self.model.active = active.clone();
                self.model.draining = draining.clone();
                self.latency = *latency_us;
            }
            Change::PointSeen(point) if &point.device_id == peer => {
                self.model.local = Some(router::PathsModel::local_of(point));
            }
            Change::PointGone(id) if id == peer => self.model.local = None,
            Change::Hints { device, hints } if *device == peer.full() => {
                self.model.hints = hints.clone();
            }
            _ => return false,
        }
        true
    }
}

impl WatchView for PathsView {
    fn sources(&self) -> &'static [Source] {
        &[
            Source::Trust,
            Source::Sessions,
            Source::Discovery,
            Source::Hints,
        ]
    }

    fn snapshot<'a>(
        &'a mut self,
        daemon: &'a Arc<Daemon>,
        marks: &'a mut SnapshotMarks,
    ) -> SnapshotFuture<'a> {
        Box::pin(async move {
            let peer = self.resolve(daemon, marks)?;
            self.latency = router::measure_path(daemon, &peer).await?;
            self.model = router::PathsModel::read(daemon, &peer, marks).await;
            self.rows = self.model.rows(self.latency);
            snapshot_body(&PathsResult {
                paths: self.rows.clone(),
            })
        })
    }

    fn apply(&mut self, change: &Change) -> Result<Vec<ChangeBody>, ServerMsg> {
        let Some(peer) = self.peer.clone() else {
            return Ok(Vec::new());
        };
        if matches!(change, Change::RecordRemoved(id) if *id == peer) {
            return Err(no_link());
        }
        if !self.apply_to_model(&peer, change) {
            return Ok(Vec::new());
        }
        let rows = self.model.rows(self.latency);
        let lines = row_lines(&self.rows, &rows);
        self.rows = rows;
        Ok(lines)
    }
}

/// The error final of a watched Point with no record.
fn no_link() -> ServerMsg {
    ServerMsg::err(IpcError::simple(ERR_NO_LINK, "error-no-link"))
}

// ---------------------------------------------------------------------------
// The views of `network local` and `network peers`
// ---------------------------------------------------------------------------

/// The view of `network local`: the host interfaces and the number of
/// discovered Points.
///
/// The view holds the follower of the host interface events while it
/// lives. Each reading of the host gives the field lines of the keys
/// that changed. Each discovery event changes `discovered_count`.
#[derive(Default)]
struct NetworkLocalView {
    /// The follower of the host interface events.
    follower: Option<Arc<crate::network::local_watch::LocalWatch>>,
    /// The last reading of the host interfaces.
    probe: Option<LocalProbe>,
    /// The Points in the discovery cache.
    discovered: HashSet<DeviceId>,
    /// The result of the last state.
    result: Option<NetworkLocalResult>,
}

/// The field lines from one `network local` result to the next, in the
/// key order of the result.
fn local_lines(before: &NetworkLocalResult, after: &NetworkLocalResult) -> Vec<ChangeBody> {
    let mut lines = Vec::new();
    if before.state != after.state {
        lines.extend(field("state", &after.state));
    }
    if before.interface_type != after.interface_type {
        lines.extend(field("interface_type", &after.interface_type));
    }
    if before.interface_name != after.interface_name {
        lines.extend(field("interface_name", &after.interface_name));
    }
    if before.local_ip != after.local_ip {
        lines.extend(field("local_ip", &after.local_ip));
    }
    if before.discovered_count != after.discovered_count {
        lines.extend(field("discovered_count", &after.discovered_count));
    }
    if before.permission_name != after.permission_name {
        lines.extend(field("permission_name", &after.permission_name));
    }
    if before.settings_path != after.settings_path {
        lines.extend(field("settings_path", &after.settings_path));
    }
    lines
}

impl WatchView for NetworkLocalView {
    fn sources(&self) -> &'static [Source] {
        &[Source::Network, Source::Discovery]
    }

    fn snapshot<'a>(
        &'a mut self,
        daemon: &'a Arc<Daemon>,
        marks: &'a mut SnapshotMarks,
    ) -> SnapshotFuture<'a> {
        Box::pin(async move {
            // The source gate holds every other reader of the host from
            // the start of the follower through the mark. A message
            // during the start reading then gives a later reading.
            let gate = daemon.local_gate().lock().await;
            let follower = daemon.follow_local_interfaces().await;
            // A follower that ended at its start cannot show the changes.
            // The watch ends with the lag end, and the next holder starts
            // a fresh follower.
            if follower.ended() {
                return Err(lagged());
            }
            let probe = match follower.reading() {
                Some(reading) => reading,
                None => router::probe_local_network(daemon).await?,
            };
            self.follower = Some(follower);
            {
                let mut registry = daemon.network_registry().lock().map_err(|_| poisoned())?;
                registry.refresh_local(&probe);
                marks.record(daemon.changes(), Source::Network);
            }
            drop(gate);
            if let Ok(cache) = daemon.discovery_cache().lock() {
                self.discovered = cache
                    .all()
                    .into_iter()
                    .map(|point| point.device_id)
                    .collect();
                marks.record(daemon.changes(), Source::Discovery);
            }
            let result = router::local_result(&probe, self.discovered.len());
            self.probe = Some(probe);
            let body = snapshot_body(&result);
            self.result = Some(result);
            body
        })
    }

    fn apply(&mut self, change: &Change) -> Result<Vec<ChangeBody>, ServerMsg> {
        match change {
            Change::LocalInterface(probe) => self.probe = Some(probe.clone()),
            // The follower failed, so the watch cannot show every
            // change, and it ends. A new watch starts a fresh follower
            // and a fresh snapshot.
            Change::LocalLagged => return Err(lagged()),
            Change::PointSeen(point) => {
                self.discovered.insert(point.device_id.clone());
            }
            Change::PointGone(id) => {
                self.discovered.remove(id);
            }
            _ => return Ok(Vec::new()),
        }
        let (Some(probe), Some(before)) = (&self.probe, &self.result) else {
            return Ok(Vec::new());
        };
        let after = router::local_result(probe, self.discovered.len());
        let lines = local_lines(before, &after);
        self.result = Some(after);
        Ok(lines)
    }
}

// ---------------------------------------------------------------------------
// The view of `process list`
// ---------------------------------------------------------------------------

/// The view of `process list`: the rows of the holder mirror.
///
/// The view keeps the rows of the last state in start order. A mirror
/// change gives the row lines between the rows before and after it. An
/// entry of a new ID is `added` and a gone one is `removed` with its last
/// values. A stop mark makes the row `updated` with the `ending` state.
/// A kind word that no holder row carries keeps no row and gives no
/// line.
struct ProcessListView {
    /// The params of the command, unchanged.
    params: Vec<u8>,
    /// Whether the kind word keeps the rows of the holder.
    keeps: bool,
    /// The rows of the last state, in start order.
    rows: Vec<ProcessInfo>,
}

impl ProcessListView {
    /// A view of the command with these params.
    fn new(params: Vec<u8>) -> Self {
        Self {
            params,
            keeps: false,
            rows: Vec::new(),
        }
    }

    /// The row of one mirror entry. A row of the same ID keeps its state,
    /// so a stop mark stays on the row.
    fn row_of(&self, entry: &HolderEntry) -> ProcessInfo {
        let mut row = entry.to_info();
        if let Some(old) = self.rows.iter().find(|old| old.id == entry.id) {
            row.state.clone_from(&old.state);
        }
        row
    }
}

impl WatchView for ProcessListView {
    fn sources(&self) -> &'static [Source] {
        &[Source::Mirror]
    }

    fn refresh_mirror_first(&self) -> bool {
        true
    }

    fn snapshot<'a>(
        &'a mut self,
        daemon: &'a Arc<Daemon>,
        marks: &'a mut SnapshotMarks,
    ) -> SnapshotFuture<'a> {
        Box::pin(async move {
            let params: ProcessListParams =
                decode_body(&self.params).map_err(|_| invalid_params())?;
            let word = params.kind.as_deref();
            self.keeps = word.is_none_or(|word| {
                crate::ProcessKind::from_word(word) == Some(crate::ProcessKind::Terminal)
            });
            let result = router::process_list_marked(daemon, word, marks);
            self.rows.clone_from(&result.processes);
            snapshot_body(&result)
        })
    }

    fn apply(&mut self, change: &Change) -> Result<Vec<ChangeBody>, ServerMsg> {
        if !self.keeps {
            return Ok(Vec::new());
        }
        let mut rows = self.rows.clone();
        match change {
            Change::MirrorAdded(entry) => {
                let row = self.row_of(entry);
                match rows.iter_mut().find(|old| old.id == entry.id) {
                    Some(old) => *old = row,
                    None => rows.push(row),
                }
            }
            Change::MirrorRemoved(id) => rows.retain(|old| old.id != *id),
            Change::MirrorReplaced(entries) => {
                rows = entries.iter().map(|entry| self.row_of(entry)).collect();
            }
            Change::MirrorStopping { id, ending } => {
                let state = if *ending {
                    crate::process::ProcessState::Ending
                } else {
                    crate::process::ProcessState::Running
                };
                if let Some(row) = rows.iter_mut().find(|row| row.id == *id) {
                    row.state = state.as_str().to_string();
                }
            }
            _ => return Ok(Vec::new()),
        }
        let lines = row_lines(&self.rows, &rows);
        self.rows = rows;
        Ok(lines)
    }
}

// ---------------------------------------------------------------------------
// The view of `terminal list`
// ---------------------------------------------------------------------------

/// The rows of `terminal list` among the entries of the mirror: one per
/// terminal session, in start order. An Agent session is no row of it.
fn session_rows<'a>(
    entries: impl IntoIterator<Item = &'a HolderEntry>,
) -> Vec<TerminalSessionEntry> {
    entries
        .into_iter()
        .filter(|entry| entry.kind == crate::process::registry::ProcessKind::Terminal)
        .filter_map(|entry| entry.summary.as_deref().cloned())
        .map(crate::ipc_server::session_entry)
        .collect()
}

/// The view of `terminal list` on this Point: the holder mirror.
///
/// The watch follows the sessions of this Point alone. A remote Point
/// has no mirror here. Params that name a Point or a network thus get
/// the error of bad params. The rows are the terminal sessions of the mirror.
/// The `holder` field follows the state that the last start of a feed
/// found.
struct TerminalListView {
    /// The params of the command, unchanged.
    params: Vec<u8>,
    /// The holder word of the last state.
    holder: String,
    /// The rows of the last state, in start order.
    rows: Vec<TerminalSessionEntry>,
}

impl TerminalListView {
    /// A view of the command with these params.
    fn new(params: Vec<u8>) -> Self {
        Self {
            params,
            holder: String::new(),
            rows: Vec::new(),
        }
    }
}

impl WatchView for TerminalListView {
    fn sources(&self) -> &'static [Source] {
        &[Source::Mirror]
    }

    fn refresh_mirror_first(&self) -> bool {
        true
    }

    fn snapshot<'a>(
        &'a mut self,
        daemon: &'a Arc<Daemon>,
        marks: &'a mut SnapshotMarks,
    ) -> SnapshotFuture<'a> {
        Box::pin(async move {
            let params: PointParams = decode_body(&self.params).map_err(|_| invalid_params())?;
            if !params.point.is_empty() || params.network.is_some() {
                return Err(invalid_params());
            }
            let hub = daemon.changes();
            let registry = daemon.processes();
            let rows = registry.rows_then(None, || marks.record(hub, Source::Mirror));
            self.rows = session_rows(rows.iter().map(|row| match row {
                crate::process::ProcessRow::Holder(entry) => entry,
            }));
            // A holder change after the mark is applied as a change. It
            // then gives no line, because the state read below shows it.
            let holder = crate::ipc_server::holder_word(registry.holder_state());
            self.holder = holder.to_string();
            snapshot_body(&TerminalListResult {
                holder: self.holder.clone(),
                sessions: self.rows.clone(),
            })
        })
    }

    fn apply(&mut self, change: &Change) -> Result<Vec<ChangeBody>, ServerMsg> {
        let mut rows = self.rows.clone();
        match change {
            Change::MirrorAdded(entry) => {
                if let Some(row) = session_rows([entry]).pop() {
                    match rows.iter_mut().find(|old| old.id == row.id) {
                        Some(old) => *old = row,
                        None => rows.push(row),
                    }
                }
            }
            Change::MirrorRemoved(id) => rows.retain(|old| old.id != *id),
            Change::MirrorReplaced(entries) => rows = session_rows(entries),
            Change::HolderState(state) => {
                let word = crate::ipc_server::holder_word(*state);
                if self.holder == word {
                    return Ok(Vec::new());
                }
                self.holder = word.to_string();
                return Ok(field("holder", &self.holder).into_iter().collect());
            }
            _ => return Ok(Vec::new()),
        }
        let lines = row_lines(&self.rows, &rows);
        self.rows = rows;
        Ok(lines)
    }
}

// ---------------------------------------------------------------------------
// The view of `agent session list`
// ---------------------------------------------------------------------------

/// The number of the attached clients of one mirror entry.
fn attached_of(entry: &HolderEntry) -> u32 {
    entry
        .summary
        .as_deref()
        .map_or(0, |summary| summary.attached)
}

/// The attached counts of the Agent sessions among mirror entries, by
/// holder session ID.
fn agent_attached<'a>(entries: impl IntoIterator<Item = &'a HolderEntry>) -> HashMap<String, u32> {
    entries
        .into_iter()
        .filter(|entry| entry.kind == crate::process::registry::ProcessKind::Agent)
        .map(|entry| (entry.id.clone(), attached_of(entry)))
        .collect()
}

/// The view of `agent session list` on this Point: the session records
/// and the holder mirror.
///
/// The rows are the records of the Agent sessions, in the order of
/// creation. The mirror gives the number of attached clients of each
/// process. A new record is `added`, and a removed record is `removed`.
/// A change of a value of a row is `updated`.
///
/// The watch follows this Point alone, and it reads no agent store.
/// Params that name a Point, a network, or the saved sessions thus get
/// the error of bad params. The `holder` field follows the state that
/// the last start of a feed found. The display name of an Agent is the
/// one at the last read of the names. The snapshot reads them. A record
/// change that names an Agent without a name reads them again. That
/// Agent was added after the last read, or it was removed. A removed
/// Agent then gets an empty name, so the read runs once for it.
struct AgentSessionListView {
    /// The params of the command, unchanged.
    params: Vec<u8>,
    /// The Agent whose rows the view keeps, when the params name one.
    agent: Option<String>,
    /// The Agent sessions of the Service, after the snapshot.
    sessions: Option<Arc<crate::agent_session::AgentSessions>>,
    /// The display names of the Agents at their last read, by ID.
    names: BTreeMap<String, String>,
    /// The records of the last state, in the order of creation.
    records: Vec<SessionRecord>,
    /// The attached clients of each Agent session of the mirror, by
    /// holder session ID.
    attached: HashMap<String, u32>,
    /// The holder word of the last state.
    holder: String,
    /// The rows of the last state.
    rows: Vec<AgentSessionEntry>,
}

impl AgentSessionListView {
    /// A view of the command with these params.
    fn new(params: Vec<u8>) -> Self {
        Self {
            params,
            agent: None,
            sessions: None,
            names: BTreeMap::new(),
            records: Vec::new(),
            attached: HashMap::new(),
            holder: String::new(),
            rows: Vec::new(),
        }
    }

    /// The rows of the records and the mirror counts of this view.
    fn build_rows(&self) -> Vec<AgentSessionEntry> {
        self.records
            .iter()
            .filter(|record| {
                self.agent
                    .as_deref()
                    .is_none_or(|agent| record.agent == agent)
            })
            .map(|record| {
                let attached = record
                    .process
                    .as_ref()
                    .and_then(|process| self.attached.get(&process.session))
                    .copied()
                    .unwrap_or(0);
                crate::agent_session::entry_row(record, &self.names, attached)
            })
            .collect()
    }
}

impl WatchView for AgentSessionListView {
    fn sources(&self) -> &'static [Source] {
        &[Source::Mirror, Source::AgentSessions]
    }

    fn refresh_mirror_first(&self) -> bool {
        true
    }

    fn snapshot<'a>(
        &'a mut self,
        daemon: &'a Arc<Daemon>,
        marks: &'a mut SnapshotMarks,
    ) -> SnapshotFuture<'a> {
        Box::pin(async move {
            let params: AgentSessionListParams =
                decode_body(&self.params).map_err(|_| invalid_params())?;
            if params.point.is_some() || params.network.is_some() || params.all {
                return Err(invalid_params());
            }
            self.agent = params.agent;
            let hub = daemon.changes();
            let sessions = daemon.agent_sessions();
            // The follower marks a record as ended when its process
            // leaves the mirror. A watch needs it also when no session
            // command came first.
            sessions.follow_mirror();
            let (records, sequence) = sessions.watch_snapshot(hub).await.map_err(|refusal| {
                ServerMsg::err(crate::ipc_server::agent_session_error(
                    &refusal.code,
                    refusal.detail.as_deref(),
                    None,
                ))
            })?;
            marks.record_sequence(Source::AgentSessions, sequence);
            self.records = records;
            self.names = sessions.agent_names().await;
            self.sessions = Some(Arc::clone(sessions));
            let registry = daemon.processes();
            let entries = registry.rows_then(None, || marks.record(hub, Source::Mirror));
            self.attached = agent_attached(entries.iter().map(|row| match row {
                crate::process::ProcessRow::Holder(entry) => entry,
            }));
            // A holder change after the mark is applied as a change. It
            // then gives no line, because the state read below shows it.
            self.holder = crate::ipc_server::holder_word(registry.holder_state()).to_string();
            self.rows = self.build_rows();
            snapshot_body(&AgentSessionListResult {
                holder: self.holder.clone(),
                sessions: self.rows.clone(),
                saved: Vec::new(),
                warnings: Vec::new(),
            })
        })
    }

    fn apply(&mut self, change: &Change) -> Result<Vec<ChangeBody>, ServerMsg> {
        match change {
            Change::AgentRecords(records) => {
                self.records.clone_from(records);
                // An Agent that was added after the last read of the
                // names has no name here yet.
                let missed = self
                    .records
                    .iter()
                    .any(|record| !self.names.contains_key(&record.agent));
                if missed && let Some(sessions) = &self.sessions {
                    self.names = sessions.agent_names_now();
                    // A record can outlive its Agent. The registry then
                    // holds no name for it, and each later change would
                    // read the names again.
                    for record in &self.records {
                        self.names.entry(record.agent.clone()).or_default();
                    }
                }
            }
            Change::MirrorAdded(entry) => {
                if entry.kind == crate::process::registry::ProcessKind::Agent {
                    self.attached.insert(entry.id.clone(), attached_of(entry));
                }
            }
            Change::MirrorRemoved(id) => {
                self.attached.remove(id);
            }
            Change::MirrorReplaced(entries) => self.attached = agent_attached(entries),
            Change::HolderState(state) => {
                let word = crate::ipc_server::holder_word(*state);
                if self.holder == word {
                    return Ok(Vec::new());
                }
                self.holder = word.to_string();
                return Ok(field("holder", &self.holder).into_iter().collect());
            }
            _ => return Ok(Vec::new()),
        }
        let rows = self.build_rows();
        let lines = row_lines(&self.rows, &rows);
        self.rows = rows;
        Ok(lines)
    }
}

/// The peers and the state that one overlay node reported last.
#[derive(Debug, Clone, Default)]
pub struct PeerSet {
    /// The state word of the node.
    pub state: String,
    /// The peers of the node.
    pub peers: Vec<OverlayPeer>,
}

/// Follow the peer changes of one overlay node.
///
/// The sink stores each report of the node in `sets` and publishes it
/// under the lock of `sets`. A node without a peer subscription keeps no
/// sink, and its profile gets no entry.
pub(crate) fn follow_peers(
    hub: &Arc<ChangeHub>,
    sets: &Arc<Mutex<HashMap<String, PeerSet>>>,
    profile: &str,
    stack: &dyn lptr_transport::stack::NetworkStack,
) {
    let hub = Arc::clone(hub);
    let store = Arc::clone(sets);
    let profile_id = profile.to_string();
    let followed = stack.watch_peers(lptr_transport::stack::PeerSink::new(move |update| {
        let state = update.state.to_string();
        let mut sets = store.lock().unwrap_or_else(PoisonError::into_inner);
        sets.insert(
            profile_id.clone(),
            PeerSet {
                state: state.clone(),
                peers: update.peers.clone(),
            },
        );
        hub.publish(Change::OverlayPeers {
            profile: profile_id.clone(),
            state,
            peers: update.peers,
        });
    }));
    if !followed {
        tracing::debug!(profile, "the node of the profile reports no peer change");
    }
}

/// The view of `network peers`: the peers of one overlay profile and
/// its state.
///
/// A node with a peer subscription gives the rows and the state at each
/// report. Each peer is `added`, `updated`, or `removed` by its address.
/// Without a subscription the rows stay as the snapshot read them. The
/// state of the registry then gives the `state` line.
struct NetworkPeersView {
    /// The params of the command, unchanged.
    params: Vec<u8>,
    /// The profile ID, after the snapshot.
    profile: Option<String>,
    /// Whether the node of the profile reports its peers.
    reported: bool,
    /// The state of the last state.
    state: String,
    /// The rows of the last state.
    rows: Vec<NetworkPeerRow>,
}

impl NetworkPeersView {
    /// A view of the command with these params.
    fn new(params: Vec<u8>) -> Self {
        Self {
            params,
            profile: None,
            reported: false,
            state: String::new(),
            rows: Vec::new(),
        }
    }

    /// The `state` line when the state changed.
    fn state_line(&mut self, state: &str) -> Vec<ChangeBody> {
        if self.state == state {
            return Vec::new();
        }
        self.state = state.to_string();
        field("state", &self.state).into_iter().collect()
    }
}

impl WatchView for NetworkPeersView {
    fn sources(&self) -> &'static [Source] {
        &[Source::Network, Source::Peers]
    }

    fn snapshot<'a>(
        &'a mut self,
        daemon: &'a Arc<Daemon>,
        marks: &'a mut SnapshotMarks,
    ) -> SnapshotFuture<'a> {
        Box::pin(async move {
            let params: NetworkPeersParams =
                decode_body(&self.params).map_err(|_| invalid_params())?;
            let profile = router::peers_profile(daemon, &params.network, marks)?;
            let reported = {
                let sets = daemon.overlay_peers().lock().map_err(|_| poisoned())?;
                marks.record(daemon.changes(), Source::Peers);
                sets.get(&profile.id).cloned()
            };
            let result = match reported {
                Some(set) => {
                    self.reported = true;
                    // The rows and the state are those of the last report.
                    // The latency comes from a live read, as in `network
                    // peers`. A report can be old, and it holds no
                    // measured value of a direct peer.
                    let live = router::peers_of_profile(daemon, &profile).await;
                    NetworkPeersResult {
                        peers: with_live_latency(router::peer_rows(set.peers), &live.peers),
                        state: set.state,
                    }
                }
                None => router::peers_of_profile(daemon, &profile).await,
            };
            self.profile = Some(profile.id);
            self.state = result.state.clone();
            self.rows = result.peers.clone();
            snapshot_body(&result)
        })
    }

    fn apply(&mut self, change: &Change) -> Result<Vec<ChangeBody>, ServerMsg> {
        let Some(id) = self.profile.clone() else {
            return Ok(Vec::new());
        };
        match change {
            // The node reports its own state. The registry state then
            // gives no line.
            Change::ProfileState { id: changed, state } if *changed == id && !self.reported => {
                Ok(self.state_line(state))
            }
            Change::OverlayPeers {
                profile,
                state,
                peers,
            } if *profile == id => {
                self.reported = true;
                let rows = router::peer_rows(peers.clone());
                let mut lines = row_lines(&self.rows, &rows);
                self.rows = rows;
                lines.extend(self.state_line(state));
                Ok(lines)
            }
            // The profile left the registry. The watch ends as a watch
            // of an unknown network does.
            Change::ProfileRemoved { id: removed } if *removed == id => {
                let mut args = std::collections::BTreeMap::new();
                args.insert("name".to_string(), id);
                args.insert("known".to_string(), String::new());
                Err(ServerMsg::err(IpcError::with_args(
                    ERR_UNKNOWN_NETWORK,
                    "error-unknown-network-name",
                    args,
                )))
            }
            _ => Ok(Vec::new()),
        }
    }
}

/// The rows of a peer report with the latency of a live read.
///
/// A row takes the latency of the live row with its address. A row
/// without a live row keeps its own value.
fn with_live_latency(
    mut rows: Vec<lptr_ipc::NetworkPeerRow>,
    live: &[lptr_ipc::NetworkPeerRow],
) -> Vec<lptr_ipc::NetworkPeerRow> {
    for row in &mut rows {
        if let Some(measured) = live.iter().find(|peer| peer.address == row.address) {
            row.latency_ms = measured.latency_ms;
        }
    }
    rows
}

/// The view of one command name, or `None` outside the ten.
fn view_of(cmd: &str, params: Vec<u8>) -> Option<Box<dyn WatchView>> {
    if !WATCH_COMMANDS.contains(&cmd) {
        return None;
    }
    let view: Box<dyn WatchView> = match cmd {
        CMD_STATUS => Box::<StatusView>::default(),
        CMD_PATHS => Box::new(PathsView::new(params)),
        CMD_CONTROL_LIST => Box::new(LinkListView {
            sets: LinkSets::default(),
            rows: Vec::new(),
            rows_of: control_rows,
            body_of: |points| snapshot_body(&ControlListResult { points }),
        }),
        CMD_GRANT_LIST => Box::new(LinkListView {
            sets: LinkSets::default(),
            rows: Vec::new(),
            rows_of: grant_rows,
            body_of: |points| snapshot_body(&GrantListResult { points }),
        }),
        CMD_GRANT_REQUESTS => Box::<GrantRequestsView>::default(),
        CMD_NETWORK_LOCAL => Box::<NetworkLocalView>::default(),
        CMD_NETWORK_PEERS => Box::new(NetworkPeersView::new(params)),
        CMD_PROCESS_LIST => Box::new(ProcessListView::new(params)),
        CMD_TERMINAL_LIST => Box::new(TerminalListView::new(params)),
        CMD_AGENT_SESSION_LIST => Box::new(AgentSessionListView::new(params)),
        _ => return None,
    };
    Some(view)
}

// ---------------------------------------------------------------------------
// The watch flow
// ---------------------------------------------------------------------------

/// How a watch ended.
#[derive(Debug)]
enum End {
    /// The client closed its connection or sent a message.
    ClientGone,
    /// The hub is gone. The relay ends with no final. A running Service
    /// never gets here: see [`SubscriptionEnd::Closed`].
    Closed,
    /// The queue of the watch was full.
    Lagged,
    /// A change took the object of the watch away. The final names why.
    Ended(ServerMsg),
}

/// Handle the `watch` command with its streaming reply.
///
/// The flow subscribes to the sources of the command, reads the snapshot,
/// and sends it as the first update. Then it sends one change update per
/// event until the client closes. A full queue ends the watch with the
/// lag code. No `ready` update precedes the snapshot.
pub(crate) async fn handle_watch_flow(
    daemon: &Arc<Daemon>,
    params: &[u8],
    reader: OwnedReadHalf,
    writer: &mut OwnedWriteHalf,
) -> Result<(), CodecError> {
    let Ok(params) = decode_body::<WatchParams>(params) else {
        return crate::ipc_server::timed_write_msg(writer, &invalid_params()).await;
    };
    let Some(view) = view_of(&params.cmd, params.params) else {
        let reply = router::unknown_command(&params.cmd);
        return crate::ipc_server::timed_write_msg(writer, &reply).await;
    };
    serve_view(daemon, &params.cmd, view, reader, writer).await
}

/// Run one watch of a view on its connection.
///
/// The flow subscribes to the sources of the view first. Then it reads
/// the snapshot and sends it. A change after the subscribe thus reaches
/// the watch, also when it lands during the snapshot read.
async fn serve_view(
    daemon: &Arc<Daemon>,
    cmd: &str,
    mut view: Box<dyn WatchView>,
    reader: OwnedReadHalf,
    writer: &mut OwnedWriteHalf,
) -> Result<(), CodecError> {
    let hub = Arc::clone(daemon.changes());
    let mut subscription = hub.subscribe(view.sources());
    if view.refresh_mirror_first() {
        daemon.terminal().refresh_mirror().await;
    }
    let mut marks = SnapshotMarks::new(hub.sequence());
    let body = match view.snapshot(daemon, &mut marks).await {
        Ok(body) => body,
        Err(reply) => return crate::ipc_server::timed_write_msg(writer, &reply).await,
    };
    let _open = hub.open_watch(cmd);
    crate::ipc_server::timed_write_msg(writer, &update(&WatchUpdate::Snapshot(body))?).await?;
    let mut gone = tokio::spawn(client_gone(reader));
    let end = relay(&mut subscription, view.as_mut(), &marks, writer, &mut gone).await;
    gone.abort();
    match end? {
        End::ClientGone | End::Closed => Ok(()),
        End::Lagged => crate::ipc_server::write_server_msg(writer, &lagged()).await,
        End::Ended(reply) => crate::ipc_server::write_server_msg(writer, &reply).await,
    }
}

/// Send one change update per event until the watch ends.
///
/// An event at or below the mark of its source is in the snapshot
/// already, so the relay skips it. A write carries no deadline: a slow
/// client holds its own queue, and the lag end covers a full one.
async fn relay(
    subscription: &mut Subscription,
    view: &mut dyn WatchView,
    marks: &SnapshotMarks,
    writer: &mut OwnedWriteHalf,
    gone: &mut tokio::task::JoinHandle<()>,
) -> Result<End, CodecError> {
    loop {
        let next = tokio::select! {
            _ = &mut *gone => return Ok(End::ClientGone),
            next = subscription.next() => next,
        };
        match next {
            Ok(event) => {
                if marks.covers(&event) {
                    continue;
                }
                let lines = match view.apply(&event.change) {
                    Ok(lines) => lines,
                    Err(reply) => return Ok(End::Ended(reply)),
                };
                for change in lines {
                    write_msg(writer, &update(&WatchUpdate::Change(change))?).await?;
                }
            }
            Err(SubscriptionEnd::Lagged) => return Ok(End::Lagged),
            Err(SubscriptionEnd::Closed) => return Ok(End::Closed),
        }
    }
}

/// Wait until the client of a watch is gone.
///
/// The client sends nothing during a watch. Any message, and the end of
/// the connection, end the watch.
pub(crate) async fn client_gone(mut reader: OwnedReadHalf) {
    let _ = read_msg::<ClientMsg>(&mut reader).await;
}

/// One update message of the watch stream.
fn update(body: &WatchUpdate) -> Result<ServerMsg, CodecError> {
    Ok(ServerMsg::Update {
        body: encode_body(body)?,
    })
}

/// The lag final of a watch: the watch cannot show every change.
fn lagged() -> ServerMsg {
    ServerMsg::err(IpcError::simple(ERR_WATCH_LAGGED, KEY_WATCH_LAGGED))
}

/// The error of a request with bad parameters.
fn invalid_params() -> ServerMsg {
    ServerMsg::err(IpcError::simple("invalid_params", "error-invalid-params"))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// The bound of one wait of these cases.
    const BOUND: Duration = Duration::from_secs(5);

    /// A peer for the Session events.
    fn peer(n: u8) -> DeviceId {
        DeviceId::from_spki(&[n; 16])
    }

    /// A Session change of one peer.
    fn session_change(n: u8) -> Change {
        Change::Session {
            peer: peer(n),
            active: Some(SessionPath::default()),
            draining: None,
            latency_us: None,
        }
    }

    /// Read the next event inside the bound.
    async fn next_of(subscription: &mut Subscription) -> Result<ChangeEvent, SubscriptionEnd> {
        tokio::time::timeout(BOUND, subscription.next())
            .await
            .expect("an event inside the bound")
    }

    /// Events of two sources arrive in the order of the sequence: one
    /// queue holds the events of both sources.
    ///
    /// Falsification: push at the front in `WatchQueue::push`. The order
    /// assertion goes RED.
    #[tokio::test]
    async fn events_keep_the_sequence_order() {
        let hub = Arc::new(ChangeHub::new());
        let mut subscription = hub.subscribe(&[Source::Sessions, Source::Advertising]);
        let mut expected = Vec::new();
        for n in 0..20u8 {
            let change = if n % 3 == 0 {
                Change::Advertising(n % 2 == 0)
            } else {
                session_change(n)
            };
            expected.push(hub.publish(change));
        }
        let mut seen = Vec::new();
        for _ in 0..20 {
            seen.push(next_of(&mut subscription).await.expect("an event").seq);
        }
        assert_eq!(seen, expected, "the events come in sequence order");
        let unsorted: Vec<u64> = (1..=20).collect();
        assert_eq!(seen, unsorted, "the sequence counts from one");
    }

    /// Events of two sources come out in the order in which the hub
    /// published them. Two threads publish while the watch reads.
    ///
    /// One thread publishes Session events and one thread publishes the
    /// advertising flag. The watch reads at the same time on another
    /// thread. The case runs 100 rounds of 4000 events. Every event
    /// arrives once. No event comes after an event with a higher number.
    ///
    /// Falsification: let `Subscription::next` take the held event of the
    /// lowest source index first. A drain of one channel per source does
    /// that. The inversion count goes RED.
    #[test]
    fn two_sources_keep_the_publish_order() {
        const ROUNDS: usize = 100;
        const PER_SOURCE: u32 = 2000;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime");
        runtime.block_on(async {
            let mut inversions = 0usize;
            let mut first: Option<(u64, u64)> = None;
            for _ in 0..ROUNDS {
                let hub = Arc::new(ChangeHub::with_queue(1 << 16));
                let mut subscription = hub.subscribe(&[Source::Sessions, Source::Advertising]);
                let sessions = Arc::clone(&hub);
                let flags = Arc::clone(&hub);
                let threads = [
                    std::thread::spawn(move || {
                        for n in 0..PER_SOURCE {
                            sessions.publish(session_change((n % 251) as u8));
                        }
                    }),
                    std::thread::spawn(move || {
                        for n in 0..PER_SOURCE {
                            flags.publish(Change::Advertising(n % 2 == 0));
                        }
                    }),
                ];
                let mut last = 0u64;
                let mut counts = [0u32; 2];
                for _ in 0..2 * PER_SOURCE {
                    let event = next_of(&mut subscription).await.expect("an event");
                    if event.seq <= last {
                        inversions += 1;
                        first.get_or_insert((last, event.seq));
                    }
                    last = last.max(event.seq);
                    counts[usize::from(event.change.source() == Source::Advertising)] += 1;
                }
                for thread in threads {
                    thread.join().expect("a publisher");
                }
                assert_eq!(counts, [PER_SOURCE; 2], "every event arrives once");
            }
            assert_eq!(
                inversions, 0,
                "events of two sources keep the publish order; first inversion {first:?}"
            );
        });
    }

    /// An event that the snapshot shows is skipped by the mark of its
    /// source. An event after the state read of its source gives one
    /// change, also when it lands during the snapshot read.
    ///
    /// The first part checks the marks against the hub alone. The second
    /// part runs the watch flow on a socket. Its view changes the flag
    /// before the state read and again after it. Only the second change
    /// reaches the watch. The third part changes the flag twice before
    /// the read of the real status view. The snapshot shows the end state,
    /// and no line of the two changes follows it.
    ///
    /// Falsification: skip the `record` call of the advertising read in
    /// `StatusSets::read_marked`. The status part then gets two stale
    /// lines, and the case goes RED.
    #[tokio::test]
    async fn snapshot_after_subscribe() {
        let hub = Arc::new(ChangeHub::new());
        let mut subscription = hub.subscribe(&[Source::Sessions, Source::Mirror]);
        let mut marks = SnapshotMarks::new(hub.sequence());
        let before = hub.publish(session_change(1));
        marks.record(&hub, Source::Sessions);
        let mirror = hub.publish(Change::MirrorRemoved("0a0b0c0d".to_string()));
        let after = hub.publish(session_change(2));
        let mut applied = Vec::new();
        for _ in 0..3 {
            let event = next_of(&mut subscription).await.expect("an event");
            if !marks.covers(&event) {
                applied.push(event.seq);
            }
        }
        assert_eq!(before, 1, "the first event of the hub");
        assert_eq!(
            applied,
            [mirror, after],
            "the read shows the first Session event only"
        );
        let unsubscribed = hub.subscribe(&[]);
        assert!(
            Source::ALL
                .iter()
                .all(|source| !unsubscribed.follows(*source)),
            "an empty subscription follows no source"
        );

        // The flow on a socket: one change before the state read and
        // one after it, both during the snapshot read.
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        let mut client = serve_on_socket(&daemon, tmp.path(), Box::new(RacingView)).await;
        let snapshot: bool = decode_body(&client.snapshot().await).expect("the flag");
        assert!(snapshot, "the snapshot shows the change before the read");
        let lines = client.lines_for(Duration::from_millis(300)).await;
        assert_eq!(
            fields(lines)
                .into_iter()
                .map(|(field, value)| (field, text(&value)))
                .collect::<Vec<_>>(),
            [("advertising".to_string(), "false".to_string())],
            "only the change after the read reaches the watch"
        );

        // The status view: two opposite changes before its read.
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        let mut client =
            serve_on_socket(&daemon, tmp.path(), Box::new(TwiceBeforeStatus::default())).await;
        let status: StatusResult = decode_body(&client.snapshot().await).expect("the status");
        assert!(
            !status.discovery.advertising,
            "the snapshot shows the end state"
        );
        daemon.set_advertising(true);
        let lines = client.lines_for(Duration::from_millis(300)).await;
        assert_eq!(
            fields(lines)
                .into_iter()
                .map(|(field, value)| (field, text(&value)))
                .collect::<Vec<_>>(),
            [("discovery".to_string(), "advertising=true".to_string())],
            "no stale line of the two changes; the later change gives one line"
        );
    }

    /// Serve one watch of `view` on a socket in `dir` and return the
    /// client.
    async fn serve_on_socket(
        daemon: &Arc<Daemon>,
        dir: &std::path::Path,
        view: Box<dyn WatchView>,
    ) -> Client {
        let path = dir.join("view.sock");
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).expect("the socket binds");
        let client = tokio::net::UnixStream::connect(&path)
            .await
            .expect("the client connects");
        let (server, _) = listener.accept().await.expect("the server accepts");
        let (reader, mut writer) = server.into_split();
        let served = Arc::clone(daemon);
        tokio::spawn(
            async move { serve_view(&served, CMD_STATUS, view, reader, &mut writer).await },
        );
        Client { stream: client }
    }

    /// A view of the advertising flag whose read races with two changes.
    ///
    /// The read sets the flag before its state read and clears it after.
    /// The snapshot is the flag that the state read saw. Every event gives
    /// one line with its value, so a stale event shows as a line.
    struct RacingView;

    impl WatchView for RacingView {
        fn sources(&self) -> &'static [Source] {
            &[Source::Advertising]
        }

        fn snapshot<'a>(
            &'a mut self,
            daemon: &'a Arc<Daemon>,
            marks: &'a mut SnapshotMarks,
        ) -> SnapshotFuture<'a> {
            Box::pin(async move {
                daemon.set_advertising(true);
                let seen = {
                    let flag = daemon.advertising().lock().expect("the flag");
                    marks.record(daemon.changes(), Source::Advertising);
                    *flag
                };
                daemon.set_advertising(false);
                encode_body(&seen).map_err(|_| invalid_params())
            })
        }

        fn apply(&mut self, change: &Change) -> Result<Vec<ChangeBody>, ServerMsg> {
            Ok(match change {
                Change::Advertising(on) => field("advertising", on).into_iter().collect(),
                _ => Vec::new(),
            })
        }
    }

    /// Two opposite changes during the snapshot read give no line.
    ///
    /// The two changes land after the subscribe and before the state read
    /// of their source. The snapshot shows the state after them. The relay
    /// skips both events by the mark of the source. A later change gives
    /// exactly one line.
    ///
    /// Falsification: change `<=` to `<` in `SnapshotMarks::covers`, or
    /// delete the skip in `relay`. A line of the two changes then
    /// reaches the watch, and the case goes RED.
    #[tokio::test]
    async fn two_opposite_changes_in_the_read_give_no_line() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        let mut client = serve_on_socket(&daemon, tmp.path(), Box::new(TwoBeforeRead)).await;
        let snapshot: bool = decode_body(&client.snapshot().await).expect("the flag");
        assert!(
            !snapshot,
            "the snapshot shows the state after the two changes"
        );
        let lines = client.lines_for(Duration::from_millis(300)).await;
        assert!(
            lines.is_empty(),
            "no line for the two changes before the read: {:?}",
            fields(lines)
        );
        daemon.set_advertising(true);
        let lines = client.lines_for(Duration::from_millis(300)).await;
        assert_eq!(
            fields(lines)
                .into_iter()
                .map(|(field, value)| (field, text(&value)))
                .collect::<Vec<_>>(),
            [("advertising".to_string(), "true".to_string())],
            "the change after the snapshot gives one line"
        );
    }

    /// A view of the advertising flag whose read follows two opposite
    /// changes.
    ///
    /// The read sets the flag and clears it again. Then it reads the flag
    /// and records the mark. Every event gives one line with its value.
    /// An event that the relay does not skip thus shows as a line.
    struct TwoBeforeRead;

    impl WatchView for TwoBeforeRead {
        fn sources(&self) -> &'static [Source] {
            &[Source::Advertising]
        }

        fn snapshot<'a>(
            &'a mut self,
            daemon: &'a Arc<Daemon>,
            marks: &'a mut SnapshotMarks,
        ) -> SnapshotFuture<'a> {
            Box::pin(async move {
                daemon.set_advertising(true);
                daemon.set_advertising(false);
                let seen = {
                    let flag = daemon.advertising().lock().expect("the flag");
                    marks.record(daemon.changes(), Source::Advertising);
                    *flag
                };
                encode_body(&seen).map_err(|_| invalid_params())
            })
        }

        fn apply(&mut self, change: &Change) -> Result<Vec<ChangeBody>, ServerMsg> {
            Ok(match change {
                Change::Advertising(on) => field("advertising", on).into_iter().collect(),
                _ => Vec::new(),
            })
        }
    }

    /// The status view after two opposite changes of the flag.
    ///
    /// The changes land after the subscribe and before the state read of
    /// the status view.
    #[derive(Default)]
    struct TwiceBeforeStatus {
        /// The real status view.
        inner: StatusView,
    }

    impl WatchView for TwiceBeforeStatus {
        fn sources(&self) -> &'static [Source] {
            self.inner.sources()
        }

        fn snapshot<'a>(
            &'a mut self,
            daemon: &'a Arc<Daemon>,
            marks: &'a mut SnapshotMarks,
        ) -> SnapshotFuture<'a> {
            daemon.set_advertising(true);
            daemon.set_advertising(false);
            self.inner.snapshot(daemon, marks)
        }

        fn apply(&mut self, change: &Change) -> Result<Vec<ChangeBody>, ServerMsg> {
            self.inner.apply(change)
        }
    }

    /// The paths watch resolves its Point before the snapshot route.
    ///
    /// A Point with no record ends the watch with `no_link`, and no
    /// snapshot comes. A linked Point with no address fails at the dial
    /// of the route. The view still holds the Point, so the removal of
    /// its record after the mark ends the watch with `no_link`.
    ///
    /// Falsification: resolve the Point after the route in
    /// `PathsView::snapshot`. The failed route then leaves no Point, the
    /// removal gives no end, and the case goes RED.
    #[tokio::test]
    async fn the_paths_watch_resolves_before_the_route() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        let code_of = |reply: ServerMsg| match reply {
            ServerMsg::Final {
                ok: false,
                error: Some(error),
                ..
            } => error.code,
            other => panic!("an error final: {other:?}"),
        };
        let params = |id: &DeviceId| {
            encode_body(&PointParams {
                point: id.full(),
                network: None,
            })
            .expect("the params encode")
        };

        // A Point with no record.
        let mut view = view_of(CMD_PATHS, params(&peer(4))).expect("paths takes a watch");
        let mut marks = SnapshotMarks::new(daemon.changes().sequence());
        let reply = view.snapshot(&daemon, &mut marks).await.err();
        assert_eq!(
            reply.map(code_of).as_deref(),
            Some(ERR_NO_LINK),
            "an unknown Point ends the watch with no_link"
        );

        // A linked Point whose route fails at the dial.
        let linked = peer(3);
        daemon
            .trust_store()
            .lock()
            .expect("the store")
            .add_link(
                &linked,
                &lptr_identity::SpkiDer::from(vec![3; 16]),
                "peer",
                1,
            )
            .expect("the link");
        let mut view = view_of(CMD_PATHS, params(&linked)).expect("paths takes a watch");
        let mut subscription = daemon.changes().subscribe(view.sources());
        let mut marks = SnapshotMarks::new(daemon.changes().sequence());
        let routed = tokio::time::timeout(BOUND, view.snapshot(&daemon, &mut marks))
            .await
            .expect("the route ends inside the bound");
        assert!(routed.is_err(), "the Point has no address");
        daemon
            .trust_store()
            .lock()
            .expect("the store")
            .remove(&linked)
            .expect("the removal");
        let event = next_of(&mut subscription).await.expect("the removal event");
        assert!(!marks.covers(&event), "the removal comes after the mark");
        let end = view.apply(&event.change).err();
        assert_eq!(
            end.map(code_of).as_deref(),
            Some(ERR_NO_LINK),
            "the removal ends the watch with no_link"
        );
    }

    /// A full queue ends the watch with the lag end. No event merges
    /// with another before the bound.
    ///
    /// Falsification: return `Closed` for a lagged queue in
    /// `Subscription::next`. The assertion on the end then goes RED.
    #[tokio::test]
    async fn a_full_queue_ends_the_watch() {
        let hub = Arc::new(ChangeHub::with_queue(8));
        let mut subscription = hub.subscribe(&[Source::Sessions]);
        for n in 0..8u8 {
            hub.publish(session_change(n));
        }
        for n in 1..=8u64 {
            let event = next_of(&mut subscription).await.expect("an event");
            assert_eq!(event.seq, n, "every event before the bound arrives");
        }
        for n in 0..9u8 {
            hub.publish(session_change(n));
        }
        assert_eq!(
            next_of(&mut subscription).await.err(),
            Some(SubscriptionEnd::Lagged),
            "the ninth event over the bound ends the watch"
        );
        let mut other = hub.subscribe(&[Source::Sessions]);
        hub.publish(session_change(9));
        assert!(
            next_of(&mut other).await.is_ok(),
            "another watch of the hub goes on"
        );
    }

    /// One queue bounds the events of all the sources of a watch. Three
    /// sources with three events each overflow a queue of eight. The
    /// eight events before the bound never arrive. The lag end comes
    /// first, so no line reports a state after a lost event.
    ///
    /// Falsification: give each source its own bound in `WatchQueue::push`
    /// (count only the events of the pushed source). The lag assertion
    /// goes RED.
    #[tokio::test]
    async fn one_queue_bounds_many_sources() {
        let hub = Arc::new(ChangeHub::with_queue(8));
        let mut subscription =
            hub.subscribe(&[Source::Sessions, Source::Discovery, Source::Mirror]);
        let mut unwatched = hub.subscribe(&[Source::Links]);
        for n in 0..3u8 {
            hub.publish(session_change(n));
            hub.publish(Change::PointGone(peer(n)));
            hub.publish(Change::MirrorRemoved(format!("0000000{n}")));
        }
        assert_eq!(
            next_of(&mut subscription).await.err(),
            Some(SubscriptionEnd::Lagged),
            "nine events of three sources overflow one queue of eight"
        );
        let mut fresh = hub.subscribe(&[Source::Sessions, Source::Discovery, Source::Mirror]);
        for n in 0..4u8 {
            hub.publish(session_change(n));
            hub.publish(Change::PointGone(peer(n)));
        }
        let mut seen = Vec::new();
        for _ in 0..8 {
            seen.push(next_of(&mut fresh).await.expect("an event").seq);
        }
        let first = seen[0];
        assert_eq!(
            seen,
            (first..first + 8).collect::<Vec<u64>>(),
            "eight events of two sources fit, in sequence order"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), unwatched.next())
                .await
                .is_err(),
            "a watch of another source holds no event"
        );
    }

    /// The bound counts the events that the queue still holds. A watch
    /// that read one of eight events holds seven. A refill of eight then
    /// overflows the queue, also though no single burst exceeds the
    /// bound.
    ///
    /// Falsification: move the whole queue into a batch of the
    /// subscription at each read in `Subscription::next`. The batch holds
    /// events outside the bound, and the lag assertion goes RED.
    #[tokio::test]
    async fn a_refill_counts_the_held_events() {
        let hub = Arc::new(ChangeHub::with_queue(8));
        let mut subscription = hub.subscribe(&[Source::Sessions, Source::Mirror]);
        for n in 0..8u8 {
            hub.publish(session_change(n));
        }
        assert_eq!(next_of(&mut subscription).await.expect("an event").seq, 1);
        hub.publish(Change::MirrorRemoved("0a0b0c0d".to_string()));
        for n in 0..7u8 {
            hub.publish(session_change(n));
        }
        assert_eq!(
            next_of(&mut subscription).await.err(),
            Some(SubscriptionEnd::Lagged),
            "seven held events and eight new ones overflow the queue of eight"
        );

        // A refill that fits keeps every event in order.
        let mut fits = hub.subscribe(&[Source::Sessions, Source::Mirror]);
        let first = hub.sequence() + 1;
        for n in 0..8u8 {
            hub.publish(session_change(n));
        }
        for _ in 0..4 {
            next_of(&mut fits).await.expect("an event");
        }
        for n in 0..4u8 {
            hub.publish(Change::MirrorRemoved(format!("0000000{n}")));
        }
        let mut seen = Vec::new();
        for _ in 0..8 {
            seen.push(next_of(&mut fits).await.expect("an event").seq);
        }
        assert_eq!(
            seen,
            (first + 4..first + 12).collect::<Vec<u64>>(),
            "four held events and four new ones fill the queue exactly"
        );
    }

    /// The end of the hub ends the subscription after its held events.
    /// A real Service ends a watch by the process exit instead.
    ///
    /// Falsification: return `Lagged` for a closed queue in
    /// `Subscription::next`. The assertion then goes RED.
    #[tokio::test]
    async fn the_stop_ends_the_watch() {
        let hub = Arc::new(ChangeHub::new());
        let mut subscription = hub.subscribe(&[Source::Sessions, Source::Mirror]);
        hub.publish(Change::MirrorRemoved("0a0b0c0d".to_string()));
        drop(hub);
        let event = next_of(&mut subscription).await.expect("the last event");
        assert!(matches!(event.change, Change::MirrorRemoved(_)));
        assert_eq!(
            next_of(&mut subscription).await.err(),
            Some(SubscriptionEnd::Closed),
            "the watch ends after the last event"
        );
    }

    /// The open-watch guard counts one watch while it lives.
    #[tokio::test]
    async fn the_guard_counts_the_watch() {
        let hub = Arc::new(ChangeHub::new());
        assert_eq!(hub.open_watches(), 0);
        let guard = hub.open_watch(CMD_STATUS);
        assert_eq!(hub.open_watches(), 1);
        drop(guard);
        assert_eq!(hub.open_watches(), 0);
        assert!(
            view_of(CMD_SELF, Vec::new()).is_none(),
            "self takes no watch"
        );
        assert!(view_of(CMD_STATUS, Vec::new()).is_some());
    }

    /// One mirror entry of a terminal session.
    fn mirror_entry(id: &str) -> HolderEntry {
        let controller = peer(9);
        HolderEntry {
            id: id.to_string(),
            controller_id: controller.full(),
            controller_short_id: controller.short(),
            controller_name: "desk".to_string(),
            started_at: 1_700_000_000,
            cwd: "/tmp".to_string(),
            command: "/bin/sh".to_string(),
            pid: 4242,
            session: None,
            child: false,
            handle: None,
            summary: None,
            kind: crate::process::registry::ProcessKind::Terminal,
            agent: None,
        }
    }

    /// The facts of one record of a linked Point with the control-link
    /// marker.
    fn linked_record(n: u8) -> RecordFacts {
        RecordFacts {
            device_id: peer(n),
            display_name: "peer".to_string(),
            control_since: Some(1),
            granted_at: None,
        }
    }

    /// The facts of one inbound request in a state.
    fn request(id: &str, state: lptr_trust::link::RequestState) -> RequestFacts {
        RequestFacts {
            id: id.to_string(),
            peer_short_id: peer(7).short(),
            peer_name: "peer".to_string(),
            direction: lptr_trust::link::Direction::Inbound,
            kind: lptr_trust::link::LinkKind::Control,
            state,
            remaining_secs: 100,
        }
    }

    /// The field name and the decoded value of each line.
    fn fields(lines: Vec<ChangeBody>) -> Vec<(String, ciborium::Value)> {
        lines
            .into_iter()
            .map(|line| match line {
                ChangeBody::Field { field, value } => {
                    let value = ciborium::de::from_reader(&value[..]).expect("a cbor value");
                    (field, value)
                }
                ChangeBody::Row { .. } => panic!("status gives the field form"),
            })
            .collect()
    }

    /// The text form of one CBOR value, for a short assertion.
    fn text(value: &ciborium::Value) -> String {
        match value {
            ciborium::Value::Integer(n) => i128::from(*n).to_string(),
            ciborium::Value::Bool(b) => b.to_string(),
            ciborium::Value::Map(entries) => entries
                .iter()
                .map(|(k, v)| format!("{}={}", k.as_text().unwrap_or("?"), text(v)))
                .collect::<Vec<_>>()
                .join(","),
            other => format!("{other:?}"),
        }
    }

    /// The status view gives one field line per changed count, in the key
    /// order of the snapshot. An event that changes no count gives no
    /// line, and an event applied twice gives one line.
    ///
    /// Falsification: compare `before.sessions` with `after.processes` in
    /// `StatusView::diff`. The sessions assertion goes RED.
    #[test]
    fn status_view_field_diff() {
        use lptr_trust::link::RequestState;
        let mut view = StatusView::default();
        let lines = |view: &mut StatusView, change: Change| -> Vec<(String, String)> {
            fields(view.apply(&change).expect("the status view never ends"))
                .into_iter()
                .map(|(field, value)| (field, text(&value)))
                .collect()
        };
        let line_of = |field: &str, value: &str| (field.to_string(), value.to_string());

        assert_eq!(
            lines(&mut view, Change::RecordWritten(linked_record(3))),
            [line_of("links", "control=1,grant=0,online=0")]
        );
        assert!(
            lines(&mut view, Change::RecordWritten(linked_record(3))).is_empty(),
            "the same record twice changes no count"
        );
        assert_eq!(
            lines(&mut view, session_change(3)),
            [
                line_of("links", "control=1,grant=0,online=1"),
                line_of("sessions", "1"),
            ],
            "a Session of a linked Point changes two counts"
        );
        assert_eq!(
            lines(
                &mut view,
                Change::RequestAdded(request("0a0b0c0d", RequestState::Pending))
            ),
            [line_of("requests", "pending=1")]
        );
        assert!(
            lines(
                &mut view,
                Change::RequestUpdated(request("0a0b0c0d", RequestState::Verifying))
            )
            .is_empty(),
            "a verifying request stays open"
        );
        assert_eq!(
            lines(
                &mut view,
                Change::RequestRemoved(request("0a0b0c0d", RequestState::Denied))
            ),
            [line_of("requests", "pending=0")]
        );
        assert_eq!(
            lines(&mut view, Change::MirrorAdded(mirror_entry("5e55b001"))),
            [line_of("processes", "1")]
        );
        assert_eq!(
            lines(&mut view, Change::MirrorReplaced(Vec::new())),
            [line_of("processes", "0")]
        );
        assert_eq!(
            lines(&mut view, Change::Advertising(true)),
            [line_of("discovery", "advertising=true")]
        );
        assert!(
            lines(&mut view, Change::PointGone(peer(8))).is_empty(),
            "an unlinked Point changes no count"
        );
        assert_eq!(
            lines(
                &mut view,
                Change::Session {
                    peer: peer(3),
                    active: None,
                    draining: Some(SessionPath::default()),
                    latency_us: None,
                }
            ),
            [
                line_of("links", "control=1,grant=0,online=0"),
                line_of("sessions", "0"),
            ],
            "a draining Session is no active Session"
        );
        assert_eq!(
            lines(&mut view, Change::RecordRemoved(peer(3))),
            [line_of("links", "control=0,grant=0,online=0")]
        );
    }

    /// The `status` watch on the socket follows its sources. The case
    /// writes the trust store, a discovery entry, the advertising flag,
    /// and a mirror entry. Each gives its field line, in order. The snapshot carries the counts after the refresh of
    /// the mirror.
    ///
    /// Falsification: drop the `install_sinks` call in `with_identity`.
    /// The first change read goes RED.
    #[tokio::test]
    async fn status_watch_follows_the_sources() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        // SAFETY: `getuid` reads the real user of this process. It takes
        // no argument and touches no memory.
        let uid = unsafe { libc::getuid() };
        let server = crate::ipc_server::IpcServer::new(Arc::clone(&daemon), uid);
        let path = tmp.path().join("watch.sock");
        let listener = tokio::net::UnixListener::bind(&path).expect("the socket binds");

        let mut client = Client::connect(&server, &listener, &path).await;
        client.watch(CMD_STATUS).await;
        let status: StatusResult = decode_body(&client.snapshot().await).expect("the status");
        assert_eq!(
            status.processes, 0,
            "no holder runs, so the mirror is empty"
        );
        assert_eq!(status.links.control, 0);

        let linked = peer(3);
        daemon
            .trust_store()
            .lock()
            .expect("the store")
            .add_link(
                &linked,
                &lptr_identity::SpkiDer::from(vec![3; 16]),
                "peer",
                1,
            )
            .expect("the link");
        daemon
            .discovery_cache()
            .lock()
            .expect("the cache")
            .insert(DiscoveredPoint {
                device_id: linked.clone(),
                addrs: vec!["192.0.2.7".parse().expect("an address")],
                port: 47100,
                target_capable: true,
                seen_at: std::time::Instant::now(),
            });
        daemon.set_advertising(true);
        daemon.processes().mirror_add(mirror_entry("5e55b001"));

        let mut seen = Vec::new();
        for _ in 0..4 {
            let line = client.change().await;
            let [(field, value)] =
                <[(String, ciborium::Value); 1]>::try_from(fields(vec![line])).expect("one field");
            seen.push((field, text(&value)));
        }
        let line_of = |field: &str, value: &str| (field.to_string(), value.to_string());
        assert_eq!(
            seen,
            [
                line_of("links", "control=1,grant=0,online=0"),
                line_of("links", "control=1,grant=0,online=1"),
                line_of("discovery", "advertising=true"),
                line_of("processes", "1"),
            ],
            "one line per mutation, in order"
        );
    }

    /// A trust write takes no longer with open watches. One watch reads
    /// the line of each write before the next write. A second watch never
    /// reads its socket. Each of 20 writes ends within the one-second
    /// bound.
    ///
    /// Falsification: sleep three seconds in the trust sink of
    /// `install_sinks`. The bound assertion of the first write goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_trust_write_does_not_wait_for_a_watch() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(
            Daemon::start_with_watch_queue(tmp.path().to_path_buf(), 8).expect("the daemon starts"),
        );
        // SAFETY: `getuid` reads the real user of this process. It takes
        // no argument and touches no memory.
        let uid = unsafe { libc::getuid() };
        let server = crate::ipc_server::IpcServer::new(Arc::clone(&daemon), uid);
        let path = tmp.path().join("watch.sock");
        let listener = tokio::net::UnixListener::bind(&path).expect("the socket binds");
        let mut reading = Client::connect(&server, &listener, &path).await;
        reading.watch(CMD_STATUS).await;
        reading.snapshot().await;
        let mut held = Client::connect(&server, &listener, &path).await;
        held.watch(CMD_STATUS).await;
        held.snapshot().await;

        const WRITES: u8 = 20;
        for n in 0..WRITES {
            let started = std::time::Instant::now();
            daemon
                .trust_store()
                .lock()
                .expect("the store")
                .add_link(
                    &peer(n),
                    &lptr_identity::SpkiDer::from(vec![n; 16]),
                    "peer",
                    1,
                )
                .expect("the link");
            let took = started.elapsed();
            assert!(
                took < Duration::from_secs(1),
                "write {n} takes {took:?} under two watches"
            );
            let line = reading.change().await;
            let [(field, value)] =
                <[(String, ciborium::Value); 1]>::try_from(fields(vec![line])).expect("one field");
            assert_eq!(
                (field.as_str(), text(&value)),
                ("links", format!("control={},grant=0,online=0", n + 1)),
                "the reading watch gets each write"
            );
        }
        drop(held);
    }

    /// One client connection to an in-process Service on a socket.
    struct Client {
        /// The connection of the client.
        stream: tokio::net::UnixStream,
    }

    impl Client {
        /// Connect one client and let the server handle the connection.
        async fn connect(
            server: &crate::ipc_server::IpcServer,
            listener: &tokio::net::UnixListener,
            path: &std::path::Path,
        ) -> Self {
            let stream = tokio::net::UnixStream::connect(path)
                .await
                .expect("the client connects");
            let (accepted, _) = listener.accept().await.expect("the server accepts");
            server.handle_connection(accepted).await;
            Self { stream }
        }

        /// Send one request.
        async fn request(&mut self, cmd: &str, params: &[u8]) {
            let message = ClientMsg::Request {
                v: PROTOCOL_VERSION,
                cmd: cmd.to_string(),
                params: params.to_vec(),
            };
            write_msg(&mut self.stream, &message)
                .await
                .expect("the request is sent");
        }

        /// Send one `watch` request of a command.
        async fn watch(&mut self, cmd: &str) {
            let params = encode_body(&WatchParams {
                cmd: cmd.to_string(),
                params: Vec::new(),
            })
            .expect("the params encode");
            self.request(CMD_WATCH, &params).await;
        }

        /// Read the snapshot update.
        async fn snapshot(&mut self) -> Vec<u8> {
            let message = self.read().await.expect("the snapshot message");
            let ServerMsg::Update { body } = message else {
                panic!("the snapshot is an update: {message:?}");
            };
            match decode_body(&body).expect("a watch update") {
                WatchUpdate::Snapshot(snapshot) => snapshot,
                other => panic!("the first update is the snapshot: {other:?}"),
            }
        }

        /// Read one change update.
        async fn change(&mut self) -> ChangeBody {
            let message = self.read().await.expect("the change message");
            let ServerMsg::Update { body } = message else {
                panic!("a change is an update: {message:?}");
            };
            match decode_body(&body).expect("a watch update") {
                WatchUpdate::Change(change) => change,
                other => panic!("a later update is a change: {other:?}"),
            }
        }

        /// Read every change update that arrives within `quiet` of the
        /// last one.
        async fn lines_for(&mut self, quiet: Duration) -> Vec<ChangeBody> {
            let mut lines = Vec::new();
            while let Ok(message) = tokio::time::timeout(quiet, read_msg(&mut self.stream)).await {
                let Ok(ServerMsg::Update { body }) = message else {
                    panic!("a change is an update: {message:?}");
                };
                match decode_body(&body).expect("a watch update") {
                    WatchUpdate::Change(change) => lines.push(change),
                    other => panic!("a later update is a change: {other:?}"),
                }
            }
            lines
        }

        /// Read one server message inside the bound.
        async fn read(&mut self) -> Result<ServerMsg, CodecError> {
            tokio::time::timeout(BOUND, read_msg(&mut self.stream))
                .await
                .expect("a message inside the bound")
        }
    }

    /// The `final` at the end of a watch names the build of the Service.
    ///
    /// A client watches the local network over the socket. The follower
    /// of the host then fails, and the watch ends with the lag `final`.
    /// That `final` names the build text of this Service.
    ///
    /// Falsification: let `serve_view` write its last `final` with
    /// `write_msg`. The `final` then names no build, and the build
    /// assertion goes RED.
    #[tokio::test]
    async fn the_final_at_the_end_of_a_watch_names_the_build() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        daemon.set_local_probe(Arc::new(|| LocalProbe {
            primary_ip: Some("192.0.2.1".to_string()),
            interface: (Some("Ethernet".to_string()), Some("eth9".to_string())),
        }));
        // SAFETY: `getuid` reads the real user of this process. It takes
        // no argument and touches no memory.
        let uid = unsafe { libc::getuid() };
        let server = crate::ipc_server::IpcServer::new(Arc::clone(&daemon), uid);
        let path = tmp.path().join("watch.sock");
        let listener = tokio::net::UnixListener::bind(&path).expect("the socket binds");
        let mut client = Client::connect(&server, &listener, &path).await;
        client.watch(CMD_NETWORK_LOCAL).await;
        client.snapshot().await;
        assert!(
            daemon.fail_local_interface_events(),
            "the follower takes the failure"
        );
        let end = loop {
            match client.read().await.expect("a message of the watch") {
                ServerMsg::Update { .. } => continue,
                end => break end,
            }
        };
        let ServerMsg::Final {
            ok: false,
            error: Some(error),
            build,
            ..
        } = end
        else {
            panic!("an error final: {end:?}");
        };
        assert_eq!(error.code, ERR_WATCH_LAGGED, "the lag final");
        assert_eq!(build.as_deref(), Some(lptr_build::BUILD));
    }

    /// The watch flow on the socket. The snapshot is the first update.
    /// `self` and a name outside the nine get the unknown-command error
    /// that names the command. An input message ends the watch like a
    /// close, with no final. Both ends drop the subscription of the watch.
    ///
    /// Falsification: send a `ready` update before the snapshot in
    /// `handle_watch_flow`. The first assertion goes RED. Keep the
    /// subscription alive after the relay in `serve_view`. The drop
    /// assertion goes RED.
    #[tokio::test]
    async fn watch_flow_forms() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        // SAFETY: `getuid` reads the real user of this process. It takes
        // no argument and touches no memory.
        let uid = unsafe { libc::getuid() };
        let server = crate::ipc_server::IpcServer::new(Arc::clone(&daemon), uid);
        let path = tmp.path().join("watch.sock");
        let listener = tokio::net::UnixListener::bind(&path).expect("the socket binds");

        let mut client = Client::connect(&server, &listener, &path).await;
        client.watch(CMD_STATUS).await;
        let first = client.read().await.expect("the first message");
        let ServerMsg::Update { body } = first else {
            panic!("the first message is an update: {first:?}");
        };
        let update: WatchUpdate = decode_body(&body).expect("a watch update");
        let WatchUpdate::Snapshot(snapshot) = update else {
            panic!("the first update is the snapshot: {update:?}");
        };
        let status: StatusResult = decode_body(&snapshot).expect("the status body");
        assert_eq!(status.point.short_id, daemon.identity().device_id().short());
        assert_eq!(daemon.changes().open_watches(), 1, "one watch runs");
        assert_eq!(
            daemon.changes().subscriptions(),
            1,
            "the watch holds one subscription"
        );

        // An input message ends the watch like a close: no final comes.
        let input = ClientMsg::Input { body: vec![0xa0] };
        write_msg(&mut client.stream, &input)
            .await
            .expect("the input is sent");
        assert!(
            matches!(client.read().await, Err(CodecError::ConnectionClosed)),
            "the connection closes with no final"
        );
        let deadline = std::time::Instant::now() + BOUND;
        while daemon.changes().open_watches() != 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(daemon.changes().open_watches(), 0, "the watch is released");
        wait_subscriptions(&daemon, 0).await;

        for name in [CMD_SELF, "no_such_command"] {
            let mut client = Client::connect(&server, &listener, &path).await;
            client.watch(name).await;
            let reply = client.read().await.expect("the error final");
            let ServerMsg::Final {
                ok: false,
                error: Some(error),
                ..
            } = reply
            else {
                panic!("{name}: an error final: {reply:?}");
            };
            assert_eq!(error.code, ERR_UNKNOWN_COMMAND, "{name}");
            assert_eq!(error.args.get("cmd").map(String::as_str), Some(name));
        }

        // A client that closes releases its watch with no final.
        let mut client = Client::connect(&server, &listener, &path).await;
        client.watch(CMD_STATUS).await;
        assert!(client.read().await.is_ok(), "the snapshot arrives");
        assert_eq!(daemon.changes().subscriptions(), 1);
        drop(client);
        let deadline = std::time::Instant::now() + BOUND;
        while daemon.changes().open_watches() != 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            daemon.changes().open_watches(),
            0,
            "the close releases the watch"
        );
        wait_subscriptions(&daemon, 0).await;
    }

    /// The process rows and the kind of each line of a process watch.
    fn process_lines(lines: Vec<ChangeBody>) -> Vec<(ChangeKind, ProcessInfo)> {
        lines
            .into_iter()
            .map(|line| match line {
                ChangeBody::Row { kind, row } => (kind, decode_body(&row).expect("a process row")),
                ChangeBody::Field { field, .. } => panic!("a row line, not the field {field}"),
            })
            .collect()
    }

    /// A `process list` view with one kind word, after its snapshot.
    async fn process_view(daemon: &Arc<Daemon>, kind: Option<&str>) -> ProcessListView {
        let params = encode_body(&ProcessListParams {
            kind: kind.map(str::to_string),
        })
        .expect("the params");
        let mut view = ProcessListView::new(params);
        let mut marks = SnapshotMarks::new(daemon.changes().sequence());
        let body = view
            .snapshot(daemon, &mut marks)
            .await
            .expect("the snapshot");
        let result: ProcessListResult = decode_body(&body).expect("the process list");
        assert_eq!(
            result.processes, view.rows,
            "the snapshot holds the view rows"
        );
        view
    }

    /// The `process list` view follows the holder mirror. Each change of
    /// one entry gives one row line. An added entry is `added`. A stop
    /// mark gives `updated` with the `ending` state. A gone entry is
    /// `removed` with its last values. A list that holds the same rows
    /// gives no line. Ten entries that end in one burst give ten lines
    /// in order.
    ///
    /// Falsification: let the view skip a `removed` row, as
    /// `rows.retain(|old| old.id == *id)` keeps the gone row alone. The
    /// removed assertion goes RED.
    #[tokio::test]
    async fn process_view_follows_the_mirror() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        daemon.processes().mirror_add(mirror_entry("5e55b001"));
        let mut view = process_view(&daemon, None).await;
        assert_eq!(view.rows.len(), 1, "the snapshot holds the session");

        let child = HolderEntry {
            session: Some("5e55b001".to_string()),
            child: true,
            ..mirror_entry("c41d0001")
        };
        let added = process_lines(
            view.apply(&Change::MirrorAdded(child.clone()))
                .expect("a line"),
        );
        assert_eq!(
            added,
            [(ChangeKind::Added, child.to_info())],
            "the child is added"
        );

        let ending = process_lines(
            view.apply(&Change::MirrorStopping {
                id: "c41d0001".to_string(),
                ending: true,
            })
            .expect("a line"),
        );
        let mut stopping = child.to_info();
        stopping.state = "ending".to_string();
        assert_eq!(
            ending,
            [(ChangeKind::Updated, stopping.clone())],
            "the stop mark"
        );

        let removed = process_lines(
            view.apply(&Change::MirrorRemoved("c41d0001".to_string()))
                .expect("a line"),
        );
        assert_eq!(
            removed,
            [(ChangeKind::Removed, stopping)],
            "the gone child with its last values"
        );
        let same = view
            .apply(&Change::MirrorReplaced(vec![mirror_entry("5e55b001")]))
            .expect("no line");
        assert!(same.is_empty(), "the same rows give no line: {same:?}");

        let ids: Vec<String> = (0..10).map(|n| format!("c41d00{n:02}")).collect();
        let mut added = Vec::new();
        for id in &ids {
            added.extend(process_lines(
                view.apply(&Change::MirrorAdded(mirror_entry(id)))
                    .expect("a line"),
            ));
        }
        let mut removed = Vec::new();
        for id in &ids {
            removed.extend(process_lines(
                view.apply(&Change::MirrorRemoved(id.clone()))
                    .expect("a line"),
            ));
        }
        let order = |lines: &[(ChangeKind, ProcessInfo)], kind: ChangeKind| {
            assert!(lines.iter().all(|(each, _)| *each == kind), "{lines:?}");
            lines
                .iter()
                .map(|(_, row)| row.id.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            order(&added, ChangeKind::Added),
            ids,
            "ten added lines in order"
        );
        assert_eq!(
            order(&removed, ChangeKind::Removed),
            ids,
            "ten removed lines in order"
        );
    }

    /// A `terminal list` view of this Point, after its snapshot.
    async fn terminal_view(daemon: &Arc<Daemon>) -> (TerminalListView, TerminalListResult) {
        let params = encode_body(&PointParams {
            point: String::new(),
            network: None,
        })
        .expect("the params");
        let mut view = TerminalListView::new(params);
        let mut marks = SnapshotMarks::new(daemon.changes().sequence());
        let body = view
            .snapshot(daemon, &mut marks)
            .await
            .expect("the snapshot");
        (view, decode_body(&body).expect("the terminal list"))
    }

    /// One mirror entry of a terminal session with its summary.
    fn session_entry_of(id: &str) -> HolderEntry {
        let summary = lptr_cap_terminal::session_msg::SessionSummary {
            id: id.to_string(),
            name: format!("work-{id}"),
            shell: "/bin/sh".to_string(),
            start_dir: "/tmp".to_string(),
            created: 1_700_000_000_000,
            creator: lptr_cap_terminal::session_msg::ControllerInfo {
                id: peer(9).full(),
                short_id: peer(9).short(),
                name: "desk".to_string(),
            },
            shell_pid: 4242,
            attached: 0,
            state: "running".to_string(),
            kind: "terminal".to_string(),
            agent: None,
            command: None,
        };
        crate::process::mirror::session_entry(&summary)
    }

    /// The `terminal list` view follows the holder mirror of this Point.
    /// The snapshot holds the sessions of the mirror, with every key of a
    /// list row, and no exec child. A new holder state gives one `holder`
    /// line, and the same state gives none. A session is `added` and
    /// then `removed`. A child gives no line. A watch of another Point
    /// gets the error of bad params.
    ///
    /// Falsification: give no line for a holder change in
    /// `TerminalListView::apply`. The holder assertion goes RED.
    #[tokio::test]
    async fn terminal_view_follows_the_mirror() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        daemon.processes().mirror_add(session_entry_of("5e55a001"));
        daemon.processes().mirror_add(mirror_entry("c41da002"));
        let (mut view, snapshot) = terminal_view(&daemon).await;
        assert_eq!(snapshot.holder, "absent", "no feed started yet");
        let names: Vec<&str> = snapshot
            .sessions
            .iter()
            .map(|row| row.name.as_str())
            .collect();
        assert_eq!(names, ["work-5e55a001"], "the session alone");
        assert_eq!(snapshot.sessions[0].created, 1_700_000_000_000);

        let running = Change::HolderState(lptr_cap_terminal::session_msg::HolderState::Running);
        let lines = view.apply(&running).expect("a line");
        let [ChangeBody::Field { field, value }] = lines.as_slice() else {
            panic!("one field line: {lines:?}");
        };
        assert_eq!(field, "holder");
        assert_eq!(decode_body::<String>(value).expect("a word"), "running");
        assert!(
            view.apply(&running).expect("no line").is_empty(),
            "the same state"
        );

        let added = view
            .apply(&Change::MirrorAdded(session_entry_of("5e55a003")))
            .expect("a line");
        let removed = view
            .apply(&Change::MirrorRemoved("5e55a003".to_string()))
            .expect("a line");
        let kinds: Vec<(ChangeKind, String)> = added
            .into_iter()
            .chain(removed)
            .map(|line| match line {
                ChangeBody::Row { kind, row } => {
                    let row: TerminalSessionEntry = decode_body(&row).expect("a session row");
                    (kind, row.id)
                }
                ChangeBody::Field { field, .. } => panic!("a row line, not {field}"),
            })
            .collect();
        assert_eq!(
            kinds,
            [
                (ChangeKind::Added, "5e55a003".to_string()),
                (ChangeKind::Removed, "5e55a003".to_string())
            ]
        );
        let child = view
            .apply(&Change::MirrorAdded(mirror_entry("c41da004")))
            .expect("no line");
        assert!(child.is_empty(), "a child is no session row");

        let remote = encode_body(&PointParams {
            point: "abcd".to_string(),
            network: None,
        })
        .expect("the params");
        let mut view = TerminalListView::new(remote);
        let mut marks = SnapshotMarks::new(0);
        assert!(
            view.snapshot(&daemon, &mut marks).await.is_err(),
            "a remote Point gets no watch"
        );
    }

    /// One mirror entry of an Agent session with its attached clients.
    fn agent_entry_of(id: &str, attached: u32) -> HolderEntry {
        let summary = lptr_cap_terminal::session_msg::SessionSummary {
            id: id.to_string(),
            name: format!("task-{id}"),
            shell: "/bin/sh".to_string(),
            start_dir: "/work".to_string(),
            created: 1_700_000_000_000,
            creator: lptr_cap_terminal::session_msg::ControllerInfo {
                id: peer(9).full(),
                short_id: peer(9).short(),
                name: "desk".to_string(),
            },
            shell_pid: 4242,
            attached,
            state: "running".to_string(),
            kind: "agent".to_string(),
            agent: Some("codex-work".to_string()),
            command: Some("/bin/codex".to_string()),
        };
        crate::process::mirror::session_entry(&summary)
    }

    /// One running record of the Agent `codex-work` in a holder session.
    fn agent_record(id: &str, session: &str) -> SessionRecord {
        use lptr_cap_agent::records::{Creator, ProcessRef, STATE_RUNNING};
        SessionRecord {
            id: id.to_string(),
            name: format!("task-{id}"),
            agent: "codex-work".to_string(),
            agent_type: "codex".to_string(),
            directory: "/work".to_string(),
            branch: Some("main".to_string()),
            native_id: None,
            created: 1_700_000_000_000,
            creator: Creator {
                id: peer(9).full(),
                short_id: peer(9).short(),
                name: "desk".to_string(),
            },
            state: STATE_RUNNING.to_string(),
            process: Some(ProcessRef {
                session: session.to_string(),
                pid: 4242,
                started: 1_700_000_000_000,
                pane: 1,
            }),
        }
    }

    /// An `agent session list` view with these params, after its
    /// snapshot.
    async fn agent_view(
        daemon: &Arc<Daemon>,
        params: &AgentSessionListParams,
    ) -> Result<(AgentSessionListView, AgentSessionListResult, SnapshotMarks), ServerMsg> {
        let mut view = AgentSessionListView::new(encode_body(params).expect("the params"));
        let mut marks = SnapshotMarks::new(daemon.changes().sequence());
        let body = view.snapshot(daemon, &mut marks).await?;
        let result = decode_body(&body).expect("the session list");
        Ok((view, result, marks))
    }

    /// The row lines of one change of a view: the kind and the row.
    fn agent_lines(
        view: &mut AgentSessionListView,
        change: &Change,
    ) -> Vec<(ChangeKind, AgentSessionEntry)> {
        view.apply(change)
            .expect("the lines")
            .into_iter()
            .map(|line| match line {
                ChangeBody::Row { kind, row } => {
                    (kind, decode_body(&row).expect("an Agent session row"))
                }
                ChangeBody::Field { field, .. } => panic!("a row line, not {field}"),
            })
            .collect()
    }

    /// The `agent session list` view follows the session records and the
    /// holder mirror of this Point.
    ///
    /// The snapshot of a new Service holds no row. A new record is
    /// `added` with no attached client. A mirror entry of its process
    /// with one client gives `updated` with `attached` 1. The same entry
    /// again, and an entry of a terminal session, give no line. A native
    /// ID gives `updated`. The end of the mirror entry gives `updated`
    /// with `attached` 0. The record that reads `ended` gives `updated`
    /// with no holder session. The removed record gives `removed` with
    /// its last values. A new holder state gives one `holder` line. A
    /// view of another Agent keeps no row of this one.
    ///
    /// Params with a Point, a network, or `all` get the error of bad
    /// params.
    ///
    /// Falsification: drop the `MirrorAdded` arm of
    /// `AgentSessionListView::apply`. The `attached` assertion goes RED.
    #[tokio::test]
    async fn agent_session_view_follows_the_records_and_the_mirror() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        let own = AgentSessionListParams {
            point: None,
            agent: None,
            all: false,
            network: None,
        };
        let (mut view, snapshot, _) = agent_view(&daemon, &own).await.expect("the snapshot");
        assert_eq!(snapshot.holder, "absent", "no feed started yet");
        assert!(snapshot.sessions.is_empty());
        assert!(snapshot.saved.is_empty() && snapshot.warnings.is_empty());

        let mut record = agent_record("0a1b2c3d", "5e55a001");
        let added = agent_lines(&mut view, &Change::AgentRecords(vec![record.clone()]));
        let [(ChangeKind::Added, row)] = added.as_slice() else {
            panic!("one added line: {added:?}");
        };
        assert_eq!(
            (row.id.as_str(), row.name.as_str(), row.attached),
            ("0a1b2c3d", "task-0a1b2c3d", 0)
        );
        assert_eq!(row.state, "running");
        assert_eq!(row.session.as_deref(), Some("5e55a001"));

        let attached = agent_lines(
            &mut view,
            &Change::MirrorAdded(agent_entry_of("5e55a001", 1)),
        );
        let [(ChangeKind::Updated, row)] = attached.as_slice() else {
            panic!("one updated line: {attached:?}");
        };
        assert_eq!(row.attached, 1);
        assert!(
            agent_lines(
                &mut view,
                &Change::MirrorAdded(agent_entry_of("5e55a001", 1))
            )
            .is_empty(),
            "the same count gives no line"
        );
        assert!(
            agent_lines(
                &mut view,
                &Change::MirrorAdded(session_entry_of("5e55a001"))
            )
            .is_empty(),
            "a terminal session changes no row"
        );

        record.native_id = Some("native-1".to_string());
        let native = agent_lines(&mut view, &Change::AgentRecords(vec![record.clone()]));
        let [(ChangeKind::Updated, row)] = native.as_slice() else {
            panic!("one updated line: {native:?}");
        };
        assert_eq!(row.native_id.as_deref(), Some("native-1"));
        assert_eq!(row.attached, 1, "the count of the mirror stays");

        let detached = agent_lines(&mut view, &Change::MirrorRemoved("5e55a001".to_string()));
        let [(ChangeKind::Updated, row)] = detached.as_slice() else {
            panic!("one updated line: {detached:?}");
        };
        assert_eq!(row.attached, 0);

        record.end();
        let ended = agent_lines(&mut view, &Change::AgentRecords(vec![record.clone()]));
        let [(ChangeKind::Updated, row)] = ended.as_slice() else {
            panic!("one updated line: {ended:?}");
        };
        assert_eq!(row.state, "ended");
        assert_eq!(row.session, None);

        let removed = agent_lines(&mut view, &Change::AgentRecords(Vec::new()));
        let [(ChangeKind::Removed, row)] = removed.as_slice() else {
            panic!("one removed line: {removed:?}");
        };
        assert_eq!((row.id.as_str(), row.state.as_str()), ("0a1b2c3d", "ended"));

        let running = Change::HolderState(lptr_cap_terminal::session_msg::HolderState::Running);
        let lines = view.apply(&running).expect("a line");
        let [ChangeBody::Field { field, value }] = lines.as_slice() else {
            panic!("one field line: {lines:?}");
        };
        assert_eq!(field, "holder");
        assert_eq!(decode_body::<String>(value).expect("a word"), "running");
        assert!(view.apply(&running).expect("no line").is_empty());

        let other = AgentSessionListParams {
            agent: Some("other".to_string()),
            ..own.clone()
        };
        let (mut filtered, _, _) = agent_view(&daemon, &other).await.expect("the snapshot");
        let record = agent_record("0a1b2c3d", "5e55a001");
        assert!(
            agent_lines(&mut filtered, &Change::AgentRecords(vec![record])).is_empty(),
            "the view of another Agent keeps no row"
        );

        for refused in [
            AgentSessionListParams {
                point: Some("abcd".to_string()),
                ..own.clone()
            },
            AgentSessionListParams {
                network: Some("local".to_string()),
                ..own.clone()
            },
            AgentSessionListParams {
                all: true,
                ..own.clone()
            },
        ] {
            assert!(
                agent_view(&daemon, &refused).await.is_err(),
                "{refused:?} gets no watch"
            );
        }
    }

    /// A row of an Agent that was added after the snapshot shows the
    /// display name of the Agent.
    ///
    /// The registry holds the Agent `first-1` with the name `First
    /// Agent`, and the snapshot of a new Service reads it. The Agent
    /// `codex-work` then enters the registry with the name `Late Agent`.
    /// One change brings a record of each Agent, the one of `first-1`
    /// first. It gives two `added` lines. Each row names its Agent ID and
    /// its display name: one known name does not hide the missing one. A
    /// change of the late record keeps the name in its `updated` line.
    ///
    /// Falsification: drop the second read of the names in
    /// `AgentSessionListView::apply`. The late row then holds an empty
    /// name, and the test goes RED.
    #[tokio::test]
    async fn a_row_of_an_agent_added_after_the_snapshot_shows_its_name() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        let own = AgentSessionListParams {
            point: None,
            agent: None,
            all: false,
            network: None,
        };
        // The add runs no executable of the host.
        daemon
            .agent()
            .set_search(lptr_cap_agent::probe::SearchEnv::default());
        let add = |id: &str, name: &str| {
            daemon.agent().add(lptr_cap_agent::NewAgent {
                id: id.to_string(),
                agent_type: "codex".to_string(),
                name: name.to_string(),
                ..lptr_cap_agent::NewAgent::default()
            })
        };
        add("first-1", "First Agent").await.expect("the add");
        let (mut view, snapshot, _) = agent_view(&daemon, &own).await.expect("the snapshot");
        assert!(snapshot.sessions.is_empty());

        add("codex-work", "Late Agent").await.expect("the add");
        let first = SessionRecord {
            agent: "first-1".to_string(),
            ..agent_record("1b2c3d4e", "6f66b002")
        };
        let mut record = agent_record("0a1b2c3d", "5e55a001");
        let both = vec![first.clone(), record.clone()];
        let added = agent_lines(&mut view, &Change::AgentRecords(both));
        let [(ChangeKind::Added, known), (ChangeKind::Added, row)] = added.as_slice() else {
            panic!("two added lines: {added:?}");
        };
        assert_eq!(known.agent, "first-1");
        assert_eq!(known.agent_name, "First Agent");
        assert_eq!(row.agent, "codex-work");
        assert_eq!(row.agent_name, "Late Agent");

        record.native_id = Some("native-1".to_string());
        let updated = agent_lines(&mut view, &Change::AgentRecords(vec![first, record]));
        let [(ChangeKind::Updated, row)] = updated.as_slice() else {
            panic!("one updated line: {updated:?}");
        };
        assert_eq!(row.agent_name, "Late Agent");
    }

    /// The view reads the names once for an Agent that the registry does
    /// not hold.
    ///
    /// The record of `codex-work` outlives its Agent: the registry is
    /// empty. The first record change reads the names and finds none, so
    /// the row has an empty name. The registry then gets an Agent
    /// `codex-work` with the name `Back`. A read after that add shows in
    /// the row. Two more changes of the record keep the empty name: no
    /// read ran. The registry then gets the Agent `late-2`, and a record
    /// of it comes. The view reads the names once more. The row of
    /// `late-2` shows its name, and the row of `codex-work` now shows
    /// `Back`. So the four changes gave two reads: one for each Agent
    /// without a name.
    ///
    /// Falsification: drop the empty names after the read in
    /// `AgentSessionListView::apply`. The second change then reads the
    /// names again and shows `Back`, and the test goes RED.
    #[tokio::test]
    async fn the_names_are_read_once_for_an_agent_without_an_entry() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        let own = AgentSessionListParams {
            point: None,
            agent: None,
            all: false,
            network: None,
        };
        let (mut view, snapshot, _) = agent_view(&daemon, &own).await.expect("the snapshot");
        assert!(snapshot.sessions.is_empty());
        // The add runs no executable of the host.
        daemon
            .agent()
            .set_search(lptr_cap_agent::probe::SearchEnv::default());
        let add = |id: &str, name: &str| {
            daemon.agent().add(lptr_cap_agent::NewAgent {
                id: id.to_string(),
                agent_type: "codex".to_string(),
                name: name.to_string(),
                ..lptr_cap_agent::NewAgent::default()
            })
        };
        // The display name of each row of one change, by session ID.
        let names_of = |lines: Vec<(ChangeKind, AgentSessionEntry)>| -> BTreeMap<String, String> {
            lines
                .into_iter()
                .map(|(_, row)| (row.id, row.agent_name))
                .collect()
        };
        let named = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(id, name)| (id.to_string(), name.to_string()))
                .collect()
        };

        // The first read: the registry holds no Agent.
        let mut record = agent_record("0a1b2c3d", "5e55a001");
        let added = agent_lines(&mut view, &Change::AgentRecords(vec![record.clone()]));
        assert_eq!(names_of(added), named(&[("0a1b2c3d", "")]));

        // A read from here on finds the name `Back`.
        add("codex-work", "Back").await.expect("the add");
        record.native_id = Some("native-1".to_string());
        let second = agent_lines(&mut view, &Change::AgentRecords(vec![record.clone()]));
        assert_eq!(
            names_of(second),
            named(&[("0a1b2c3d", "")]),
            "the second change reads no name"
        );
        record.end();
        let third = agent_lines(&mut view, &Change::AgentRecords(vec![record.clone()]));
        assert_eq!(
            names_of(third),
            named(&[("0a1b2c3d", "")]),
            "the third change reads no name"
        );

        // The second read: a record of an Agent without a name comes.
        add("late-2", "Late Two").await.expect("the add");
        let late = SessionRecord {
            agent: "late-2".to_string(),
            ..agent_record("1b2c3d4e", "6f66b002")
        };
        let fourth = agent_lines(&mut view, &Change::AgentRecords(vec![record, late]));
        assert_eq!(
            names_of(fourth),
            named(&[("0a1b2c3d", "Back"), ("1b2c3d4e", "Late Two")]),
            "one read gives both names"
        );
    }

    /// Each write of the session records gives one change of the record
    /// source. A snapshot covers the writes before it.
    ///
    /// The marks of a watch start first, so their floor is before the
    /// write. The record file of the Service then gets one record. A
    /// subscription to the record source reads one change with that
    /// record. The floor does not cover it. The snapshot then reads the
    /// row and takes the mark of the record source. Its marks now cover
    /// that change. The change of a second write is not covered: the view
    /// applies it.
    ///
    /// Falsification: drop the mark of the record source in the snapshot.
    /// The marks then do not cover the first write, and the test goes RED.
    #[tokio::test]
    async fn a_record_write_gives_one_change() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        let mut subscription = daemon.changes().subscribe(&[Source::AgentSessions]);
        let own = AgentSessionListParams {
            point: None,
            agent: None,
            all: false,
            network: None,
        };
        let mut view = AgentSessionListView::new(encode_body(&own).expect("the params"));
        let mut marks = SnapshotMarks::new(daemon.changes().sequence());
        let store = daemon.agent_sessions().records();
        // The record has no process, so the snapshot marks nothing ended.
        let mut first = agent_record("0a1b2c3d", "5e55a001");
        first.end();
        let pushed = first.clone();
        store
            .update(move |records| {
                records.push(pushed);
                Ok::<_, lptr_cap_agent::records::RecordError>(((), true))
            })
            .expect("the write");
        let event = tokio::time::timeout(BOUND, subscription.next())
            .await
            .expect("a change within the bound")
            .expect("an event");
        let Change::AgentRecords(records) = &event.change else {
            panic!("a record change: {:?}", event.change);
        };
        assert_eq!(records.as_slice(), std::slice::from_ref(&first));
        assert_eq!(event.change.source(), Source::AgentSessions);
        assert!(
            !marks.covers(&event),
            "the floor of the marks is before the write"
        );

        let body = view
            .snapshot(&daemon, &mut marks)
            .await
            .expect("the snapshot");
        let snapshot: AgentSessionListResult = decode_body(&body).expect("the session list");
        assert_eq!(snapshot.sessions.len(), 1, "{snapshot:?}");
        assert_eq!(snapshot.sessions[0].id, "0a1b2c3d");
        assert!(marks.covers(&event), "the snapshot shows the first write");

        store
            .update(|records| {
                records.clear();
                Ok::<_, lptr_cap_agent::records::RecordError>(((), true))
            })
            .expect("the second write");
        let later = tokio::time::timeout(BOUND, subscription.next())
            .await
            .expect("a change within the bound")
            .expect("an event");
        assert!(matches!(&later.change, Change::AgentRecords(records) if records.is_empty()));
        assert!(!marks.covers(&later), "a later write is a change line");
    }

    /// A watch starts the follower of the mirror. The end of a process
    /// thus reaches the watch with no session command.
    ///
    /// The Service ran no session command. The snapshot of the view is
    /// its first read of the sessions. A record of a process then joins
    /// the file, and its mirror entry leaves the mirror. The follower
    /// marks the record `ended`, and the record source publishes that
    /// state.
    ///
    /// Falsification: drop the `follow_mirror` call of the snapshot. No
    /// task then marks the record, and the test goes RED.
    #[tokio::test]
    async fn a_watch_starts_the_follower_of_the_mirror() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        let own = AgentSessionListParams {
            point: None,
            agent: None,
            all: false,
            network: None,
        };
        let (_view, snapshot, _) = agent_view(&daemon, &own).await.expect("the snapshot");
        assert!(snapshot.sessions.is_empty());
        let mut subscription = daemon.changes().subscribe(&[Source::AgentSessions]);

        daemon.processes().mirror_add(agent_entry_of("5e55a001", 0));
        let record = agent_record("0a1b2c3d", "5e55a001");
        daemon
            .agent_sessions()
            .records()
            .update(move |records| {
                records.push(record);
                Ok::<_, lptr_cap_agent::records::RecordError>(((), true))
            })
            .expect("the write");
        let running = tokio::time::timeout(BOUND, subscription.next())
            .await
            .expect("the change of the write")
            .expect("an event");
        assert!(
            matches!(&running.change, Change::AgentRecords(records) if records[0].process.is_some())
        );

        assert!(daemon.processes().mirror_remove("5e55a001"));
        let ended = tokio::time::timeout(BOUND, subscription.next())
            .await
            .expect("the follower marks the record within the bound")
            .expect("an event");
        let Change::AgentRecords(records) = &ended.change else {
            panic!("a record change: {:?}", ended.change);
        };
        assert_eq!(records.len(), 1);
        assert!(records[0].is_ended(), "{:?}", records[0]);
        assert!(records[0].process.is_none());
    }

    /// Each of the ten commands has a view that follows a source. No
    /// watch thus prints its snapshot and then stays silent. A name
    /// outside the ten has no view.
    ///
    /// Falsification: give `view_of` a view that follows no source for
    /// one of the ten. The source assertion goes RED.
    #[test]
    fn every_watch_command_follows_a_source() {
        assert_eq!(WATCH_COMMANDS.len(), 10, "the ten commands");
        for cmd in WATCH_COMMANDS {
            let view = view_of(cmd, Vec::new()).unwrap_or_else(|| panic!("{cmd}: a view"));
            assert!(
                !view.sources().is_empty(),
                "{cmd}: the view follows a source"
            );
        }
        assert!(
            view_of(CMD_SELF, Vec::new()).is_none(),
            "no view outside the ten"
        );
    }

    /// The kind word of `process list --type` filters every line. The
    /// terminal word keeps the rows of the holder. The agent word and a
    /// word that no kind carries keep no row and give no line.
    ///
    /// Falsification: set `keeps` to true for every word in the snapshot
    /// of `ProcessListView`. The agent assertion goes RED.
    #[tokio::test]
    async fn process_view_keeps_the_kind_filter() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        daemon.processes().mirror_add(mirror_entry("5e55b001"));
        let mut terminal = process_view(&daemon, Some("terminal")).await;
        assert_eq!(terminal.rows.len(), 1, "the terminal word keeps the row");
        let change = Change::MirrorAdded(mirror_entry("5e55b002"));
        assert_eq!(terminal.apply(&change).expect("a line").len(), 1);
        for word in ["agent", "no-such-kind"] {
            let mut view = process_view(&daemon, Some(word)).await;
            assert!(view.rows.is_empty(), "{word}: no row");
            assert!(
                view.apply(&change).expect("no line").is_empty(),
                "{word}: no line"
            );
        }
    }

    /// The row lines name each kind by the key of the row. A removed
    /// row carries its last values. A row whose key stays and whose
    /// values change is updated. The seconds left of a request are a
    /// clock and change no line.
    ///
    /// Falsification: give an added row the kind `Updated` in
    /// `row_lines`. The kind assertion goes RED.
    #[test]
    fn row_lines_name_each_kind() {
        let row = |address: &str, presence: &str| NetworkPeerRow {
            name: "node".to_string(),
            address: address.to_string(),
            presence: presence.to_string(),
            path: None,
            relay: None,
            latency_ms: None,
        };
        let before = [row("100.64.0.1", "online"), row("100.64.0.2", "online")];
        let after = [row("100.64.0.2", "offline"), row("100.64.0.3", "online")];
        let lines: Vec<(ChangeKind, NetworkPeerRow)> = row_lines(&before, &after)
            .into_iter()
            .map(|line| match line {
                ChangeBody::Row { kind, row } => (kind, decode_body(&row).expect("a row")),
                ChangeBody::Field { field, .. } => panic!("a row line, not {field}"),
            })
            .collect();
        assert_eq!(
            lines,
            [
                (ChangeKind::Removed, row("100.64.0.1", "online")),
                (ChangeKind::Updated, row("100.64.0.2", "offline")),
                (ChangeKind::Added, row("100.64.0.3", "online")),
            ],
            "one line per row, removed first, with the values of the line"
        );
        assert!(
            row_lines(&after, &after).is_empty(),
            "an unchanged list gives no line"
        );

        let request = |remaining_secs: u64| GrantRequestInfo {
            id: "0a0b0c0d".to_string(),
            peer_short_id: peer(7).short(),
            peer_name: "peer".to_string(),
            kind: "control".to_string(),
            remaining_secs,
        };
        assert!(
            row_lines(&[request(90)], &[request(30)]).is_empty(),
            "the seconds left change no line"
        );
    }

    /// One peer of the profile `et-x` at one path.
    fn path_peer(
        path: lptr_transport::stack::PathKind,
        relay: Option<&str>,
        latency_ms: u32,
    ) -> OverlayPeer {
        OverlayPeer {
            name: "node-b".to_string(),
            address: "100.64.0.7".to_string(),
            presence: "online".to_string(),
            path: Some(path),
            relay: relay.map(str::to_string),
            latency_ms: Some(latency_ms),
        }
    }

    /// The peers view of `et-x` after a snapshot with one relayed peer.
    ///
    /// The fields hold what the snapshot of a reporting node leaves.
    fn view_after_a_relayed_snapshot() -> NetworkPeersView {
        let relayed = path_peer(
            lptr_transport::stack::PathKind::Relay,
            Some("public-node"),
            41,
        );
        NetworkPeersView {
            params: Vec::new(),
            profile: Some("et-x".to_string()),
            reported: true,
            state: "joined".to_string(),
            rows: router::peer_rows(vec![relayed]),
        }
    }

    /// The peer change of `et-x` with this state and these peers.
    fn peers_change(state: &str, peers: Vec<OverlayPeer>) -> Change {
        Change::OverlayPeers {
            profile: "et-x".to_string(),
            state: state.to_string(),
            peers,
        }
    }

    /// The lines of one apply. A row line gives its kind and its row. A
    /// field line gives its name and its text value.
    fn applied(
        view: &mut NetworkPeersView,
        change: &Change,
    ) -> Vec<Result<(ChangeKind, NetworkPeerRow), (String, String)>> {
        view.apply(change)
            .expect("the change applies")
            .into_iter()
            .map(|line| match line {
                ChangeBody::Row { kind, row } => Ok((kind, decode_body(&row).expect("a row"))),
                ChangeBody::Field { field, value } => {
                    Err((field, decode_body(&value).expect("a text value")))
                }
            })
            .collect()
    }

    /// A relayed peer that turns direct gives one `updated` row.
    ///
    /// Falsification: compare the address alone in the `changed_from` of
    /// `NetworkPeerRow`. The path change then gives no line and goes RED.
    #[test]
    fn a_path_change_gives_one_updated_row() {
        let mut view = view_after_a_relayed_snapshot();
        let direct = path_peer(lptr_transport::stack::PathKind::Direct, None, 3);
        let lines = applied(&mut view, &peers_change("joined", vec![direct]));
        assert_eq!(lines.len(), 1, "one line: {lines:?}");
        let Ok((kind, row)) = &lines[0] else {
            panic!("a row line: {lines:?}");
        };
        assert_eq!(*kind, ChangeKind::Updated);
        assert_eq!(row.path.as_deref(), Some("direct"));
        assert_eq!(row.relay, None);
        assert_eq!(
            row.latency_ms,
            Some(3),
            "the row carries the latency of the event"
        );
    }

    /// A change of the latency alone gives no line. The next line then
    /// carries the latency of its own event.
    ///
    /// Falsification: compare the whole row in the `changed_from` of
    /// `NetworkPeerRow`. The latency change then gives a line and goes RED.
    #[test]
    fn a_latency_change_alone_gives_no_row() {
        let mut view = view_after_a_relayed_snapshot();
        let slower = path_peer(
            lptr_transport::stack::PathKind::Relay,
            Some("public-node"),
            97,
        );
        let lines = applied(&mut view, &peers_change("joined", vec![slower]));
        assert!(lines.is_empty(), "a latency change alone: {lines:?}");

        let other_relay = path_peer(lptr_transport::stack::PathKind::Relay, Some("node-c"), 55);
        let lines = applied(&mut view, &peers_change("joined", vec![other_relay]));
        let rows: Vec<(ChangeKind, Option<String>, Option<u32>)> = lines
            .into_iter()
            .filter_map(Result::ok)
            .map(|(kind, row)| (kind, row.relay, row.latency_ms))
            .collect();
        assert_eq!(
            rows,
            [(ChangeKind::Updated, Some("node-c".to_string()), Some(55))],
            "a relay change gives one row with the latency of its event"
        );
    }

    /// A `down` gives one `removed` row per peer and then the `state`
    /// line with `stopped`.
    ///
    /// Falsification: emit the state line before the rows in the
    /// `apply` of `NetworkPeersView`. The order assertion goes RED.
    #[test]
    fn a_down_gives_removed_rows_and_the_stopped_state() {
        let mut view = view_after_a_relayed_snapshot();
        let lines = applied(&mut view, &peers_change("stopped", Vec::new()));
        assert_eq!(lines.len(), 2, "a removed row and a state line: {lines:?}");
        match &lines[0] {
            Ok((ChangeKind::Removed, row)) => {
                assert_eq!(row.address, "100.64.0.7");
                assert_eq!(row.path.as_deref(), Some("relay"), "the last values");
            }
            other => panic!("the removed row first: {other:?}"),
        }
        assert_eq!(
            lines[1],
            Err(("state".to_string(), "stopped".to_string())),
            "the state line follows the rows"
        );
    }

    /// A stack whose node reports its peers gives the Service one change
    /// per report. The peer table of the Service holds the last report.
    pub(crate) struct ReportingStack {
        /// The sink that the Service gave the stack.
        pub(crate) sink: Mutex<Option<lptr_transport::stack::PeerSink>>,
    }

    impl ReportingStack {
        /// Send one report of the node.
        pub(crate) fn report(&self, state: lptr_transport::stack::StackState, addresses: &[&str]) {
            let peers = addresses
                .iter()
                .map(|address| OverlayPeer {
                    name: format!("node-{address}"),
                    address: (*address).to_string(),
                    presence: "online".to_string(),
                    path: None,
                    relay: None,
                    latency_ms: None,
                })
                .collect();
            let sink = self.sink.lock().expect("the sink");
            sink.as_ref()
                .expect("the Service follows the stack")
                .send(lptr_transport::stack::PeerUpdate { state, peers });
        }
    }

    impl lptr_transport::stack::NetworkStack for ReportingStack {
        fn state_sync(&self) -> lptr_transport::stack::StackState {
            lptr_transport::stack::StackState::Joining
        }

        fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
            Vec::new()
        }

        fn peers_sync(&self) -> Vec<OverlayPeer> {
            Vec::new()
        }

        fn dial(
            &self,
            _addr: &str,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::ConnResult> {
            Box::pin(async {
                Err(lptr_transport::TransportError::Io {
                    context: "dial".into(),
                    source: std::io::Error::other("no dial in this stack"),
                })
            })
        }

        fn listen(
            &self,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::AcceptResult> {
            Box::pin(std::future::pending())
        }

        fn watch_peers(&self, sink: lptr_transport::stack::PeerSink) -> bool {
            *self.sink.lock().expect("the sink") = Some(sink);
            true
        }

        fn close(&self) -> lptr_transport::stack::BoxFut<'_, ()> {
            Box::pin(async {})
        }
    }

    /// The peer subscription of a stack publishes each report under the
    /// lock of the peer table. The table holds the last report.
    ///
    /// Falsification: drop the publish in the sink of `follow_peers`.
    /// The event assertion goes RED.
    #[tokio::test]
    async fn a_peer_report_publishes_one_change() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        let mut subscription = daemon.changes().subscribe(&[Source::Peers]);
        let stack = Arc::new(ReportingStack {
            sink: Mutex::new(None),
        });
        assert!(daemon.insert_test_stack("et-x".to_string(), stack.clone()));
        stack.report(lptr_transport::stack::StackState::Joined, &["100.64.0.7"]);
        let event = next_of(&mut subscription).await.expect("the report event");
        let Change::OverlayPeers {
            profile,
            state,
            peers,
        } = event.change
        else {
            panic!("a peer change: {:?}", event.change);
        };
        assert_eq!(profile, "et-x");
        assert_eq!(state, "joined");
        assert_eq!(
            peers
                .iter()
                .map(|peer| peer.address.as_str())
                .collect::<Vec<_>>(),
            ["100.64.0.7"]
        );
        let table = daemon.overlay_peers().lock().expect("the peer table");
        assert_eq!(
            table.get("et-x").map(|set| set.peers.len()),
            Some(1),
            "the table holds the last report"
        );
    }

    /// A stack whose live read gives fixed peers and that reports none.
    struct LiveStack(Vec<OverlayPeer>);

    impl lptr_transport::stack::NetworkStack for LiveStack {
        fn state_sync(&self) -> lptr_transport::stack::StackState {
            lptr_transport::stack::StackState::Joined
        }

        fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
            Vec::new()
        }

        fn peers_sync(&self) -> Vec<OverlayPeer> {
            self.0.clone()
        }

        fn dial(
            &self,
            _addr: &str,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::ConnResult> {
            Box::pin(async {
                Err(lptr_transport::TransportError::Io {
                    context: "dial".into(),
                    source: std::io::Error::other("no dial in this stack"),
                })
            })
        }

        fn listen(
            &self,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::AcceptResult> {
            Box::pin(std::future::pending())
        }

        fn close(&self) -> lptr_transport::stack::BoxFut<'_, ()> {
            Box::pin(async {})
        }
    }

    /// The snapshot of a reporting node takes the live latency.
    ///
    /// The last report holds the direct peer with no latency and a
    /// relayed peer with the placeholder 501. The live read of the node
    /// gives 3 and 2. The snapshot rows keep the kinds and the relay of
    /// the report and carry the live values. A peer of the report that
    /// the live read lacks keeps its own value.
    ///
    /// Falsification: take the rows of the report alone in the snapshot
    /// of `NetworkPeersView`. The direct row then has no latency, and
    /// the assertion goes RED.
    #[tokio::test]
    async fn the_peers_snapshot_takes_the_live_latency() {
        use lptr_transport::stack::PathKind;
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        let id = "easytier-00112233445566a1".to_string();
        daemon
            .network_registry()
            .lock()
            .expect("the registry")
            .add(
                id.clone(),
                crate::network::NetworkType::Easytier,
                "et-x".to_string(),
                None,
            )
            .expect("the add");
        let peer = |address: &str, path, relay: Option<&str>, latency_ms| OverlayPeer {
            name: format!("node-{address}"),
            address: address.to_string(),
            presence: "online".to_string(),
            path: Some(path),
            relay: relay.map(str::to_string),
            latency_ms,
        };
        let live = vec![
            peer("100.64.0.7", PathKind::Direct, None, Some(3)),
            peer("100.64.0.8", PathKind::Relay, Some("node-a"), Some(2)),
        ];
        assert!(daemon.insert_test_stack(id.clone(), Arc::new(LiveStack(live))));
        daemon
            .overlay_peers()
            .lock()
            .expect("the peer table")
            .insert(
                id.clone(),
                PeerSet {
                    state: "joined".to_string(),
                    peers: vec![
                        peer("100.64.0.7", PathKind::Direct, None, None),
                        peer("100.64.0.8", PathKind::Relay, Some("node-a"), Some(501)),
                        peer("100.64.0.9", PathKind::Relay, Some("node-a"), Some(9)),
                    ],
                },
            );
        let params = encode_body(&NetworkPeersParams {
            network: "et-x".to_string(),
        })
        .expect("the params");
        let mut view = NetworkPeersView::new(params);
        let mut marks = SnapshotMarks::new(daemon.changes().sequence());
        let body = view
            .snapshot(&daemon, &mut marks)
            .await
            .expect("the snapshot");
        let result: NetworkPeersResult = decode_body(&body).expect("the peers");
        let rows: Vec<(String, Option<String>, Option<u32>)> = result
            .peers
            .into_iter()
            .map(|row| (row.address, row.path, row.latency_ms))
            .collect();
        let relay = Some("relay".to_string());
        assert_eq!(
            rows,
            [
                (
                    "100.64.0.7".to_string(),
                    Some("direct".to_string()),
                    Some(3)
                ),
                ("100.64.0.8".to_string(), relay.clone(), Some(2)),
                ("100.64.0.9".to_string(), relay, Some(9)),
            ],
            "the report rows with the live latency"
        );
        assert_eq!(result.state, "joined");
    }

    /// The follower of the host interfaces takes one reading at its start
    /// and one per event. It gives each new reading to the registry. The
    /// registry publishes it. A reading equal to the last one gives
    /// nothing. The follower ends with its last holder.
    ///
    /// Falsification: drop the `emit` call in `Registry::refresh_local`.
    /// The event assertion goes RED.
    #[tokio::test]
    async fn an_interface_event_publishes_one_reading() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        let reads = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&reads);
        let reading = |last: u8| LocalProbe {
            primary_ip: Some(format!("192.0.2.{last}")),
            interface: (Some("Ethernet".to_string()), Some("eth9".to_string())),
        };
        daemon.set_local_probe(Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            reading(1)
        }));
        let mut subscription = daemon.changes().subscribe(&[Source::Network]);
        let follower = {
            let _gate = daemon.local_gate().lock().await;
            daemon.follow_local_interfaces().await
        };
        assert_eq!(follower.reading(), Some(reading(1)), "the start reading");
        assert!(
            daemon.nudge_local_interfaces(reading(2)),
            "the follower runs"
        );
        for last in [3, 3, 4] {
            assert!(
                daemon.nudge_local_interfaces(reading(last)),
                "the follower runs"
            );
        }
        for last in [2, 3, 4] {
            let event = next_of(&mut subscription).await.expect("the reading");
            let Change::LocalInterface(probe) = event.change else {
                panic!("a reading of the host: {:?}", event.change);
            };
            assert_eq!(
                probe,
                reading(last),
                "each new reading gives one event; the equal reading gives none"
            );
        }
        assert_eq!(reads.load(Ordering::SeqCst), 1, "one read at the start");
        drop(follower);
        assert!(
            !daemon.nudge_local_interfaces(reading(5)),
            "the follower ends with its last holder"
        );
    }

    /// A follower that fails ends every open `network local` watch. Under
    /// the source gate it publishes the lag change once and forgets its
    /// reading. A one-shot read then reads the host itself. The view of a
    /// watch ends with the lag final at the lag change. The next holder
    /// gets a fresh follower, which reads the host and takes later
    /// events.
    ///
    /// Falsification: drop the publish of `Change::LocalLagged` in
    /// `local_watch::follow`. No event comes, and the case goes RED.
    /// Let `Daemon::follow_local_interfaces` hand out an ended follower.
    /// The next holder then gets the failed one, and the case goes RED.
    #[tokio::test]
    async fn a_follower_failure_ends_the_local_watches_once() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        let reads = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&reads);
        let reading = |last: u8| LocalProbe {
            primary_ip: Some(format!("192.0.2.{last}")),
            interface: (Some("Ethernet".to_string()), Some("eth9".to_string())),
        };
        daemon.set_local_probe(Arc::new(move || {
            // Each read finds the host on a new address.
            let count = counted.fetch_add(1, Ordering::SeqCst);
            reading(u8::try_from(count + 1).unwrap_or(u8::MAX))
        }));
        let mut subscription = daemon.changes().subscribe(&[Source::Network]);
        let follower = {
            let _gate = daemon.local_gate().lock().await;
            daemon.follow_local_interfaces().await
        };
        assert_eq!(follower.reading(), Some(reading(1)), "the start reading");
        let mut view = NetworkLocalView::default();
        let mut marks = SnapshotMarks::new(daemon.changes().sequence());
        view.snapshot(&daemon, &mut marks)
            .await
            .expect("the snapshot of the view");
        let snapshot = next_of(&mut subscription)
            .await
            .expect("the snapshot event");
        assert!(
            matches!(snapshot.change, Change::LocalInterface(_)),
            "the snapshot gives its reading to the registry: {:?}",
            snapshot.change
        );
        assert!(
            daemon.fail_local_interface_events(),
            "the follower takes the failure"
        );
        let event = next_of(&mut subscription).await.expect("the lag change");
        assert!(
            matches!(event.change, Change::LocalLagged),
            "the failure ends the watches: {:?}",
            event.change
        );
        let end = view
            .apply(&event.change)
            .expect_err("the lag change ends the watch");
        let ServerMsg::Final {
            ok: false,
            error: Some(error),
            ..
        } = end
        else {
            panic!("an error final: {end:?}");
        };
        assert_eq!(
            (error.code.as_str(), error.key.as_str()),
            (ERR_WATCH_LAGGED, KEY_WATCH_LAGGED),
            "the lag final"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(300), subscription.next())
                .await
                .is_err(),
            "the failure gives one lag change"
        );
        assert!(follower.ended(), "the follower ended");
        assert_eq!(follower.reading(), None, "no stale reading");
        assert_eq!(
            daemon.followed_local_reading(),
            None,
            "a one-shot read reads the host itself"
        );

        let fresh = {
            let _gate = daemon.local_gate().lock().await;
            daemon.follow_local_interfaces().await
        };
        assert!(
            !Arc::ptr_eq(&fresh, &follower) && !fresh.ended(),
            "the next holder gets a fresh follower"
        );
        assert_eq!(
            fresh.reading(),
            Some(reading(2)),
            "the fresh follower reads"
        );
        assert!(
            daemon.nudge_local_interfaces(reading(9)),
            "the fresh follower takes events"
        );
        let event = next_of(&mut subscription).await.expect("a later reading");
        let Change::LocalInterface(probe) = event.change else {
            panic!("a reading of the host: {:?}", event.change);
        };
        assert_eq!(
            probe,
            reading(9),
            "a later event reaches the fresh follower"
        );
        drop(view);
        drop((follower, fresh));
    }

    /// On Linux a failed open of the kernel source fails the follower at
    /// its start. The snapshot of a watch that gets that follower ends
    /// with the lag final. The next holder starts a fresh follower, also
    /// while the failed one is held, and that follower reads the host.
    ///
    /// Falsification: let `LocalWatch::start` leave the follower live
    /// after a failed open. The snapshot then reads the host and gives no
    /// lag final, and the case goes RED.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_failed_open_ends_the_watch_and_the_next_holder_starts_afresh() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        daemon.fail_next_local_open();
        let mut view = NetworkLocalView::default();
        let mut marks = SnapshotMarks::new(daemon.changes().sequence());
        let end = view
            .snapshot(&daemon, &mut marks)
            .await
            .expect_err("a follower that failed at its start ends the watch");
        let ServerMsg::Final {
            ok: false,
            error: Some(error),
            ..
        } = end
        else {
            panic!("an error final: {end:?}");
        };
        assert_eq!(
            (error.code.as_str(), error.key.as_str()),
            (ERR_WATCH_LAGGED, KEY_WATCH_LAGGED),
            "the lag final"
        );
        assert!(view.follower.is_none(), "the watch holds no follower");

        daemon.fail_next_local_open();
        let failed = {
            let _gate = daemon.local_gate().lock().await;
            daemon.follow_local_interfaces().await
        };
        assert!(
            failed.ended(),
            "a failed open ends the follower at its start"
        );
        assert_eq!(failed.reading(), None, "no reading without a source");

        let mut view = NetworkLocalView::default();
        let mut marks = SnapshotMarks::new(daemon.changes().sequence());
        view.snapshot(&daemon, &mut marks)
            .await
            .expect("the next holder takes a snapshot");
        let fresh = view.follower.as_ref().expect("the watch holds a follower");
        assert!(
            !Arc::ptr_eq(fresh, &failed) && !fresh.ended(),
            "the next holder starts a fresh follower"
        );
        assert!(
            fresh.reading().is_some(),
            "the fresh follower reads the host"
        );
        drop(view);
        drop(failed);
    }

    /// A one-shot `network local` reads the host under the source gate,
    /// also while a follower runs. A kernel notice that comes during that
    /// read waits behind the gate. The one-shot answers the fresh reading.
    /// The follower keeps it and publishes it, and then the notice gives
    /// its own reading. A one-shot reading equal to the last one gives no
    /// change.
    ///
    /// Falsification: let `router::read_local_network` answer the reading
    /// of the follower again. The one-shot then names the old address,
    /// and the case goes RED.
    #[tokio::test]
    async fn a_one_shot_reads_the_host_while_a_notice_waits() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        let reading = |last: u8| LocalProbe {
            primary_ip: Some(format!("192.0.2.{last}")),
            interface: (Some("Ethernet".to_string()), Some("eth9".to_string())),
        };
        let host = Arc::new(Mutex::new(reading(1)));
        let reads = Arc::new(AtomicUsize::new(0));
        let (state, counted) = (Arc::clone(&host), Arc::clone(&reads));
        let service = Arc::downgrade(&daemon);
        daemon.set_local_probe(Arc::new(move || {
            if counted.fetch_add(1, Ordering::SeqCst) == 1 {
                // A kernel notice comes while the one-shot reads the host.
                let nudged = service
                    .upgrade()
                    .is_some_and(|daemon| daemon.nudge_local_interfaces(reading(9)));
                assert!(nudged, "the follower takes the notice");
            }
            state.lock().unwrap_or_else(PoisonError::into_inner).clone()
        }));
        let mut subscription = daemon.changes().subscribe(&[Source::Network]);
        let follower = {
            let _gate = daemon.local_gate().lock().await;
            daemon.follow_local_interfaces().await
        };
        assert_eq!(follower.reading(), Some(reading(1)), "the start reading");
        let one_shot = || async {
            let reply = router::route(&daemon, CMD_NETWORK_LOCAL, &[]).await;
            let ServerMsg::Final {
                ok: true,
                result: Some(body),
                ..
            } = reply
            else {
                panic!("a result final: {reply:?}");
            };
            decode_body::<NetworkLocalResult>(&body).expect("the local result")
        };

        *host.lock().unwrap_or_else(PoisonError::into_inner) = reading(2);
        let result = one_shot().await;
        assert_eq!(
            result.local_ip.as_deref(),
            Some("192.0.2.2"),
            "the one-shot answers the fresh read, not the follower"
        );
        for (last, what) in [(2, "the one-shot reading"), (9, "then the notice")] {
            let event = next_of(&mut subscription).await.expect("a reading");
            let Change::LocalInterface(probe) = event.change else {
                panic!("a reading of the host: {:?}", event.change);
            };
            assert_eq!(probe, reading(last), "{what}");
        }
        assert_eq!(
            follower.reading(),
            Some(reading(9)),
            "the follower keeps the reading of the notice"
        );

        *host.lock().unwrap_or_else(PoisonError::into_inner) = reading(9);
        let result = one_shot().await;
        assert_eq!(result.local_ip.as_deref(), Some("192.0.2.9"));
        assert!(
            tokio::time::timeout(Duration::from_millis(300), subscription.next())
                .await
                .is_err(),
            "an equal one-shot reading gives no change"
        );
        assert_eq!(
            reads.load(Ordering::SeqCst),
            3,
            "the start and two one-shot reads"
        );
        drop(follower);
    }

    /// A route record publishes the hints of its Point after the save.
    ///
    /// Falsification: drop the publish in `Daemon::record_overlay_peer`.
    /// The event assertion goes RED.
    #[tokio::test]
    async fn a_route_record_publishes_the_hints() {
        let tmp = tempfile::TempDir::new().expect("a data directory");
        let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon starts"));
        let mut subscription = daemon.changes().subscribe(&[Source::Hints]);
        daemon
            .record_overlay_peer("et-x", &peer(5), "100.64.0.9", 47_100)
            .await
            .expect("the record");
        let event = next_of(&mut subscription).await.expect("the hint event");
        let Change::Hints { device, hints } = event.change else {
            panic!("a hint change: {:?}", event.change);
        };
        assert_eq!(device, peer(5).full());
        assert_eq!(
            hints,
            [HintRow {
                profile: "et-x".to_string(),
                address: "100.64.0.9".to_string(),
                port: 47_100,
            }]
        );
    }

    /// Wait until the hub holds `count` subscriptions, inside the bound.
    async fn wait_subscriptions(daemon: &Daemon, count: usize) {
        let deadline = std::time::Instant::now() + BOUND;
        while daemon.changes().subscriptions() != count && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            daemon.changes().subscriptions(),
            count,
            "the end of the watch drops its subscription"
        );
    }
}
