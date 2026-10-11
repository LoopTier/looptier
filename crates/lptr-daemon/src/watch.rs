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

use crate::process::registry::HolderEntry;
use crate::{Daemon, router};
use lptr_identity::DeviceId;
use lptr_ipc::*;
use lptr_secure::session::SessionTable;
use lptr_transport::DiscoveredPoint;
use std::collections::{HashMap, HashSet, VecDeque};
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
const SOURCE_COUNT: usize = 8;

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
    /// The network registry: the state of each overlay profile.
    Network,
    /// The address hints of the overlay paths.
    Hints,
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
        }
    }
}

/// The public facts of one link request that an event carries.
pub use lptr_trust::link::RequestFacts;

/// The facts of one trust record that an event carries.
pub use lptr_trust::store::RecordFacts;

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
        /// Whether the peer holds an active Session now.
        active: bool,
        /// Whether the peer holds a draining Session now.
        draining: bool,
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
            Change::MirrorAdded(_) | Change::MirrorRemoved(_) | Change::MirrorReplaced(_) => {
                Source::Mirror
            }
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
        self.publish(Change::Session {
            peer: peer.clone(),
            active: table.get(peer).is_some(),
            draining: table.draining(peer).is_some(),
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
        let mark = &mut self.marks[source.index()];
        *mark = (*mark).max(hub.last_sequence(source));
    }

    /// Whether the snapshot shows `event` already.
    pub fn covers(&self, event: &ChangeEvent) -> bool {
        event.seq <= self.marks[event.change.source().index()]
    }
}

// ---------------------------------------------------------------------------
// The sinks of the sources
// ---------------------------------------------------------------------------

/// Connect the trust store, the link manager, and the discovery cache to
/// the hub.
///
/// Each source then publishes one change per mutation under its own
/// lock. A poisoned lock leaves its source without a sink: that source
/// serves no request any more.
pub(crate) fn install_sinks(
    hub: &Arc<ChangeHub>,
    trust: &Mutex<lptr_trust::store::TrustStore>,
    links: &Mutex<lptr_trust::link::LinkManager>,
    cache: &Mutex<lptr_transport::dnssd::DiscoveryCache>,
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

/// The view of a command whose change source is not wired yet.
///
/// The snapshot is the one-final reply of the command. The view follows
/// no source, so the watch stays silent until the client closes. The
/// stories of the list commands replace this view with their own.
struct OneShotView {
    /// The IPC name of the command.
    cmd: String,
    /// The params of the command, unchanged.
    params: Vec<u8>,
}

impl WatchView for OneShotView {
    fn sources(&self) -> &'static [Source] {
        &[]
    }

    fn snapshot<'a>(
        &'a mut self,
        daemon: &'a Arc<Daemon>,
        _marks: &'a mut SnapshotMarks,
    ) -> SnapshotFuture<'a> {
        Box::pin(async move {
            match router::route(daemon, &self.cmd, &self.params).await {
                ServerMsg::Final {
                    ok: true, result, ..
                } => Ok(result.unwrap_or_default()),
                other => Err(other),
            }
        })
    }

    fn apply(&mut self, _change: &Change) -> Result<Vec<ChangeBody>, ServerMsg> {
        Ok(Vec::new())
    }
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
                if *active {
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
            tracing::warn!(field = name, %error, "a watch field does not encode");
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

/// The view of `point paths` before its rows follow their sources.
///
/// The snapshot is the one-shot reply. The view follows the trust store
/// alone. The removal of the record of the watched Point ends the watch
/// with `no_link`. The rows of the paths stay silent until their view
/// replaces this one.
struct PathsView {
    /// The one-shot reply of the command.
    inner: OneShotView,
    /// The watched Point, resolved before the snapshot route.
    peer: Option<DeviceId>,
}

impl PathsView {
    /// Resolve the watched Point in the trust store and record its mark.
    ///
    /// The call runs before the route of the snapshot. A removal during
    /// the dial of the route thus gets a number above the mark. The watch
    /// then ends with `no_link`. A Point with no record ends the watch
    /// at once with `no_link`, as the one-shot command answers.
    fn resolve(&mut self, daemon: &Daemon, marks: &mut SnapshotMarks) -> Result<(), ServerMsg> {
        let params: PointParams = decode_body(&self.inner.params).map_err(|_| invalid_params())?;
        if let Some(error) = router::validate_point_prefix(&params.point) {
            return Err(ServerMsg::err(error));
        }
        let store = daemon
            .trust_store()
            .lock()
            .map_err(|_| ServerMsg::err(router::internal_ipc_error("lock poisoned")))?;
        let known: Vec<DeviceId> = store.peers().map(|p| p.device_id.clone()).collect();
        let peer = DeviceId::resolve_prefix(&params.point, &known)
            .ok()
            .and_then(|index| known.get(index).cloned())
            .ok_or_else(no_link)?;
        self.peer = Some(peer);
        marks.record(daemon.changes(), Source::Trust);
        Ok(())
    }
}

impl WatchView for PathsView {
    fn sources(&self) -> &'static [Source] {
        &[Source::Trust]
    }

    fn snapshot<'a>(
        &'a mut self,
        daemon: &'a Arc<Daemon>,
        marks: &'a mut SnapshotMarks,
    ) -> SnapshotFuture<'a> {
        Box::pin(async move {
            self.resolve(daemon, marks)?;
            self.inner.snapshot(daemon, marks).await
        })
    }

    fn apply(&mut self, change: &Change) -> Result<Vec<ChangeBody>, ServerMsg> {
        match change {
            Change::RecordRemoved(id) if self.peer.as_ref() == Some(id) => Err(no_link()),
            _ => Ok(Vec::new()),
        }
    }
}

/// The error final of a watched Point with no record.
fn no_link() -> ServerMsg {
    ServerMsg::err(IpcError::simple(ERR_NO_LINK, "error-no-link"))
}

/// The view of one command name, or `None` outside the nine.
fn view_of(cmd: &str, params: Vec<u8>) -> Option<Box<dyn WatchView>> {
    if !WATCH_COMMANDS.contains(&cmd) {
        return None;
    }
    if cmd == CMD_STATUS {
        return Some(Box::<StatusView>::default());
    }
    if cmd == CMD_PATHS {
        return Some(Box::new(PathsView {
            inner: OneShotView {
                cmd: cmd.to_string(),
                params,
            },
            peer: None,
        }));
    }
    Some(Box::new(OneShotView {
        cmd: cmd.to_string(),
        params,
    }))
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
        End::Lagged => {
            let reply = ServerMsg::err(IpcError::simple(ERR_WATCH_LAGGED, KEY_WATCH_LAGGED));
            write_msg(writer, &reply).await
        }
        End::Ended(reply) => write_msg(writer, &reply).await,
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
async fn client_gone(mut reader: OwnedReadHalf) {
    let _ = read_msg::<ClientMsg>(&mut reader).await;
}

/// One update message of the watch stream.
fn update(body: &WatchUpdate) -> Result<ServerMsg, CodecError> {
    Ok(ServerMsg::Update {
        body: encode_body(body)?,
    })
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
            active: true,
            draining: false,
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
                    active: false,
                    draining: true,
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
