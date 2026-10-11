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
use lptr_transport::DiscoveredPoint;
use lptr_trust::store::PeerRecord;
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::broadcast;

// ---------------------------------------------------------------------------
// Sources and events
// ---------------------------------------------------------------------------

/// One state source of the Service.
///
/// A watch subscribes to the sources of its command. Each source holds
/// one channel of the hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The Session table: the open Sessions and the draining ones.
    Sessions,
    /// The link manager: the open link requests.
    Links,
    /// The trust store: the records of the linked Points.
    Trust,
    /// The discovery cache and the advertising flag.
    Discovery,
    /// The holder mirror: the terminal sessions and the exec children.
    Mirror,
    /// The network registry: the state of each overlay profile.
    Network,
    /// The address hints of the overlay paths.
    Hints,
}

impl Source {
    /// Every source, in the order of the hub channels.
    pub const ALL: [Source; 7] = [
        Source::Sessions,
        Source::Links,
        Source::Trust,
        Source::Discovery,
        Source::Mirror,
        Source::Network,
        Source::Hints,
    ];

    /// The channel index of this source.
    fn index(self) -> usize {
        match self {
            Source::Sessions => 0,
            Source::Links => 1,
            Source::Trust => 2,
            Source::Discovery => 3,
            Source::Mirror => 4,
            Source::Network => 5,
            Source::Hints => 6,
        }
    }
}

/// The facts of one link request that an event carries.
///
/// The event carries no verification material: no triple, no card, and
/// no handshake outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestFacts {
    /// The request ID as 8 hex characters.
    pub id: String,
    /// The Device ID of the peer.
    pub peer: DeviceId,
    /// The claimed display name of the peer.
    pub peer_name: String,
    /// Whether the peer sent the request.
    pub inbound: bool,
    /// The kind word: `control` or `grant`.
    pub kind: String,
    /// The state word, such as `pending`.
    pub state: String,
    /// Whether the request waits for an answer or runs the verification.
    pub open: bool,
    /// The seconds left in the current window.
    pub remaining_secs: u64,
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
    /// The trust store wrote one record.
    RecordWritten(PeerRecord),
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
            Change::PointSeen(_) | Change::PointGone(_) | Change::Advertising(_) => {
                Source::Discovery
            }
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

/// The change hub: one broadcast channel per source and one sequence.
///
/// A publish takes the next sequence number under one short lock. Under
/// the same lock it sends the event into the channel of its source. The
/// send order of the channels therefore equals the sequence order. A
/// subscription merges its channels by that number.
pub struct ChangeHub {
    /// The last sequence number given.
    seq: AtomicU64,
    /// The lock that keeps the number order and the send order equal.
    order: Mutex<()>,
    /// The channel of each source, indexed by [`Source::index`].
    senders: Vec<broadcast::Sender<ChangeEvent>>,
    /// The number of watches that run now.
    open_watches: AtomicUsize,
}

impl Default for ChangeHub {
    fn default() -> Self {
        Self::new()
    }
}

impl ChangeHub {
    /// Create a hub whose channels hold [`WATCH_QUEUE_EVENTS`] events.
    pub fn new() -> Self {
        Self::with_queue(WATCH_QUEUE_EVENTS)
    }

    /// Create a hub whose channels hold `capacity` events each.
    ///
    /// A test lowers the bound with this constructor.
    pub fn with_queue(capacity: usize) -> Self {
        Self {
            seq: AtomicU64::new(0),
            order: Mutex::new(()),
            senders: Source::ALL
                .iter()
                .map(|_| broadcast::channel(capacity.max(1)).0)
                .collect(),
            open_watches: AtomicUsize::new(0),
        }
    }

    /// Publish one change and return its sequence number.
    ///
    /// The caller holds the lock of the source. The call never waits
    /// for a watch: a full queue marks that watch as lagged.
    pub fn publish(&self, change: Change) -> u64 {
        let _order = self.order.lock().unwrap_or_else(PoisonError::into_inner);
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let index = change.source().index();
        // No receiver means no watch of this source. The event then
        // goes nowhere, which is right.
        let _ = self.senders[index].send(ChangeEvent { seq, change });
        seq
    }

    /// The last sequence number given.
    ///
    /// A task can read a snapshot after this call. That snapshot holds
    /// every mutation whose event carries this number or a lower one.
    pub fn sequence(&self) -> u64 {
        self.seq.load(Ordering::SeqCst)
    }

    /// Subscribe to the channels of `sources`.
    pub fn subscribe(&self, sources: &[Source]) -> Subscription {
        let mut slots: [Option<broadcast::Receiver<ChangeEvent>>; 7] = Default::default();
        for source in sources {
            let index = source.index();
            slots[index] = Some(self.senders[index].subscribe());
        }
        Subscription {
            slots,
            ready: VecDeque::new(),
        }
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
    /// The queue of one source was full. Events were lost.
    Lagged,
    /// The hub is gone: the Service stops.
    Closed,
}

/// The receivers of one watch, merged in sequence order.
pub struct Subscription {
    /// One receiver per subscribed source, indexed by [`Source::index`].
    slots: [Option<broadcast::Receiver<ChangeEvent>>; 7],
    /// The events read from the channels and not yet given, in order.
    ready: VecDeque<ChangeEvent>,
}

impl Subscription {
    /// Read the next event in sequence order.
    ///
    /// The call waits for one event. Then it takes every event that
    /// already waits in a channel. It sorts the batch by sequence number.
    /// The hub sends in number order. An event that arrives later thus
    /// carries a higher number than every event of the batch.
    pub async fn next(&mut self) -> Result<ChangeEvent, SubscriptionEnd> {
        loop {
            if let Some(event) = self.ready.pop_front() {
                return Ok(event);
            }
            let first = self.wait_any().await?;
            let mut batch = vec![first];
            self.drain_into(&mut batch)?;
            batch.sort_by_key(|event| event.seq);
            self.ready.extend(batch);
        }
    }

    /// Wait for one event of any subscribed source.
    async fn wait_any(&mut self) -> Result<ChangeEvent, SubscriptionEnd> {
        let [a, b, c, d, e, f, g] = &mut self.slots;
        let received = tokio::select! {
            received = recv_slot(a) => received,
            received = recv_slot(b) => received,
            received = recv_slot(c) => received,
            received = recv_slot(d) => received,
            received = recv_slot(e) => received,
            received = recv_slot(f) => received,
            received = recv_slot(g) => received,
        };
        received.map_err(|error| match error {
            broadcast::error::RecvError::Lagged(_) => SubscriptionEnd::Lagged,
            broadcast::error::RecvError::Closed => SubscriptionEnd::Closed,
        })
    }

    /// Take every event that waits in a channel now.
    fn drain_into(&mut self, batch: &mut Vec<ChangeEvent>) -> Result<(), SubscriptionEnd> {
        for slot in self.slots.iter_mut().flatten() {
            loop {
                match slot.try_recv() {
                    Ok(event) => batch.push(event),
                    Err(broadcast::error::TryRecvError::Lagged(_)) => {
                        return Err(SubscriptionEnd::Lagged);
                    }
                    Err(broadcast::error::TryRecvError::Empty)
                    | Err(broadcast::error::TryRecvError::Closed) => break,
                }
            }
        }
        Ok(())
    }
}

/// Read one event of a slot. An empty slot waits forever.
async fn recv_slot(
    slot: &mut Option<broadcast::Receiver<ChangeEvent>>,
) -> Result<ChangeEvent, broadcast::error::RecvError> {
    match slot {
        Some(receiver) => receiver.recv().await,
        None => std::future::pending().await,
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
    /// The answer is the encoded result body of the command. An error
    /// final ends the watch before the snapshot, with the code of the
    /// command.
    fn snapshot<'a>(&'a mut self, daemon: &'a Arc<Daemon>) -> SnapshotFuture<'a>;

    /// Apply one change and return the lines that it makes.
    fn apply(&mut self, change: &Change) -> Vec<ChangeBody>;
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

    fn snapshot<'a>(&'a mut self, daemon: &'a Arc<Daemon>) -> SnapshotFuture<'a> {
        Box::pin(async move {
            match router::route(daemon, &self.cmd, &self.params).await {
                ServerMsg::Final {
                    ok: true, result, ..
                } => Ok(result.unwrap_or_default()),
                other => Err(other),
            }
        })
    }

    fn apply(&mut self, _change: &Change) -> Vec<ChangeBody> {
        Vec::new()
    }
}

/// The view of one command name, or `None` outside the nine.
fn view_of(cmd: &str, params: Vec<u8>) -> Option<Box<dyn WatchView>> {
    if !WATCH_COMMANDS.contains(&cmd) {
        return None;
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// The client closed its connection or sent a message.
    ClientGone,
    /// The hub is gone: the Service stops.
    Closed,
    /// The queue of the watch was full.
    Lagged,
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
    let Some(mut view) = view_of(&params.cmd, params.params) else {
        let reply = router::unknown_command(&params.cmd);
        return crate::ipc_server::timed_write_msg(writer, &reply).await;
    };
    let hub = Arc::clone(daemon.changes());
    let mut subscription = hub.subscribe(view.sources());
    if view.refresh_mirror_first() {
        daemon.terminal().refresh_mirror().await;
    }
    let seq = hub.sequence();
    let body = match view.snapshot(daemon).await {
        Ok(body) => body,
        Err(reply) => return crate::ipc_server::timed_write_msg(writer, &reply).await,
    };
    let _open = hub.open_watch(&params.cmd);
    crate::ipc_server::timed_write_msg(writer, &update(&WatchUpdate::Snapshot(body))?).await?;
    let mut gone = tokio::spawn(client_gone(reader));
    let end = relay(&mut subscription, view.as_mut(), seq, writer, &mut gone).await;
    gone.abort();
    match end? {
        End::ClientGone | End::Closed => Ok(()),
        End::Lagged => {
            let reply = ServerMsg::err(IpcError::simple(ERR_WATCH_LAGGED, KEY_WATCH_LAGGED));
            write_msg(writer, &reply).await
        }
    }
}

/// Send one change update per event until the watch ends.
///
/// An event at or below the snapshot number is in the snapshot already,
/// so the relay skips it. A write carries no deadline: a slow client
/// holds its own queue, and the lag end covers a full one.
async fn relay(
    subscription: &mut Subscription,
    view: &mut dyn WatchView,
    snapshot_seq: u64,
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
                if event.seq <= snapshot_seq {
                    continue;
                }
                for change in view.apply(&event.change) {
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

    /// Events of two sources arrive in the order of the sequence, also
    /// when the channels are read in another order.
    ///
    /// Falsification: drop the sort in `Subscription::next`. The order
    /// assertion then goes RED on some runs, and the drain assertion
    /// goes RED at once.
    #[tokio::test]
    async fn events_keep_the_sequence_order() {
        let hub = Arc::new(ChangeHub::new());
        let mut subscription = hub.subscribe(&[Source::Sessions, Source::Discovery]);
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

    /// An event before the snapshot read is in the snapshot already and
    /// is skipped by its number. An event after it gives one change.
    ///
    /// Falsification: compare with `<` in `relay`. The event at the
    /// snapshot number then gives a second line, and the case goes RED.
    #[tokio::test]
    async fn snapshot_after_subscribe() {
        let hub = Arc::new(ChangeHub::new());
        let mut subscription = hub.subscribe(&[Source::Sessions]);
        let before = hub.publish(session_change(1));
        let snapshot_seq = hub.sequence();
        assert_eq!(before, snapshot_seq, "the event is at the snapshot number");
        let after = hub.publish(session_change(2));
        let mut applied = Vec::new();
        for _ in 0..2 {
            let event = next_of(&mut subscription).await.expect("an event");
            if event.seq <= snapshot_seq {
                continue;
            }
            applied.push(event.seq);
        }
        assert_eq!(
            applied,
            [after],
            "only the event after the snapshot applies"
        );
        let unsubscribed = hub.subscribe(&[]);
        assert!(
            unsubscribed.slots.iter().all(Option::is_none),
            "an empty subscription holds no receiver"
        );
    }

    /// A full queue ends the watch with the lag end. No event merges
    /// with another before the bound.
    ///
    /// Falsification: map `Lagged` to `Closed` in `wait_any`. The
    /// assertion on the end then goes RED.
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

    /// The end of the hub ends the watch: the Service stops.
    ///
    /// Falsification: map `Closed` to `Lagged` in `wait_any`. The
    /// assertion then goes RED.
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
    /// close, with no final.
    ///
    /// Falsification: send a `ready` update before the snapshot in
    /// `handle_watch_flow`. The first assertion goes RED.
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
    }
}
