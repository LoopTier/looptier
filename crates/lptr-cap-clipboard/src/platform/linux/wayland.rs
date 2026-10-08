//! The Wayland data-control client of the Linux clipboard.
//!
//! The client connects to the socket of the display session that the
//! lookup found. It never reads the display variables of the Service.
//! It binds the ext data-control manager, else the wlr one. A display
//! with neither protocol gives no client, and the caller tries X11.
//!
//! The client reads the selection offer of the seat and owns a data
//! source after a write. Its event passes answer the `send` requests of
//! other programs. An answer never blocks the actor: it goes out in
//! parts over the passes. The primary selection is never read or
//! written.

use super::super::{
    IMAGE_MIME, KDE_HINT_MIME, ORIGIN_MIME, Payload, PlatformError, Snapshot, TEXT_MIME,
    detect_marks, origin_from_mark,
};
use super::WaylandDisplay;
use crate::clip_msg::ItemType;
use std::collections::HashMap;
use std::io::Read;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};
use wayland_client::backend::{ObjectId, WaylandError};
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::wl_callback::{self, WlCallback};
use wayland_client::protocol::wl_registry::WlRegistry;
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::{
    Connection, Dispatch, EventQueue, Proxy, QueueHandle, delegate_noop, event_created_child,
};
use wayland_protocols::ext::data_control::v1::client::{
    ext_data_control_device_v1 as ext_device, ext_data_control_manager_v1 as ext_manager,
    ext_data_control_offer_v1 as ext_offer, ext_data_control_source_v1 as ext_source,
};
use wayland_protocols_wlr::data_control::v1::client::{
    zwlr_data_control_device_v1 as wlr_device, zwlr_data_control_manager_v1 as wlr_manager,
    zwlr_data_control_offer_v1 as wlr_offer, zwlr_data_control_source_v1 as wlr_source,
};

/// The longest wait for one part of an answer of the selection owner.
const ANSWER_WAIT: Duration = Duration::from_secs(2);

/// The longest wait for the answer of the display to a round trip.
const SYNC_WAIT: Duration = Duration::from_secs(2);

/// The longest time that an answer to another program waits for its
/// reader without progress. The answer is then given up.
const SEND_WAIT: Duration = Duration::from_secs(2);

/// The text types that the client offers and reads, in order of choice.
const TEXT_TYPES: [&str; 4] = [TEXT_MIME, "text/plain", "UTF8_STRING", "STRING"];

/// The data-control globals of one display.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Globals {
    /// The version of `ext_data_control_manager_v1`, when offered.
    pub ext: Option<u32>,
    /// The version of `zwlr_data_control_manager_v1`, when offered.
    pub wlr: Option<u32>,
}

/// The selection offer of the seat.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Offer {
    /// An offer of the ext protocol.
    Ext(ext_offer::ExtDataControlOfferV1),
    /// An offer of the wlr protocol.
    Wlr(wlr_offer::ZwlrDataControlOfferV1),
}

impl Offer {
    /// The object of the offer.
    fn id(&self) -> ObjectId {
        match self {
            Offer::Ext(offer) => offer.id(),
            Offer::Wlr(offer) => offer.id(),
        }
    }

    /// Ask the owner to write one type into a descriptor.
    fn receive(&self, mime: &str, fd: std::os::fd::BorrowedFd<'_>) {
        match self {
            Offer::Ext(offer) => offer.receive(mime.to_string(), fd),
            Offer::Wlr(offer) => offer.receive(mime.to_string(), fd),
        }
    }

    /// Release the offer.
    fn destroy(&self) {
        match self {
            Offer::Ext(offer) => offer.destroy(),
            Offer::Wlr(offer) => offer.destroy(),
        }
    }
}

/// The data-control manager of the display.
#[derive(Debug, Clone)]
enum Manager {
    /// The ext protocol.
    Ext(ext_manager::ExtDataControlManagerV1),
    /// The wlr protocol.
    Wlr(wlr_manager::ZwlrDataControlManagerV1),
}

/// The data-control device of the seat.
#[derive(Debug, Clone)]
enum Device {
    /// The ext protocol.
    Ext(ext_device::ExtDataControlDeviceV1),
    /// The wlr protocol.
    Wlr(wlr_device::ZwlrDataControlDeviceV1),
}

/// One data source of the client.
#[derive(Debug, Clone)]
enum Source {
    /// The ext protocol.
    Ext(ext_source::ExtDataControlSourceV1),
    /// The wlr protocol.
    Wlr(wlr_source::ZwlrDataControlSourceV1),
}

impl Source {
    /// Offer one type.
    fn offer(&self, mime: &str) {
        match self {
            Source::Ext(source) => source.offer(mime.to_string()),
            Source::Wlr(source) => source.offer(mime.to_string()),
        }
    }

    /// Release the source.
    fn destroy(&self) {
        match self {
            Source::Ext(source) => source.destroy(),
            Source::Wlr(source) => source.destroy(),
        }
    }
}

/// The state that the events of the display change.
#[derive(Debug, Default)]
struct State {
    /// The types of each offer.
    offers: HashMap<ObjectId, Vec<String>>,
    /// The selection offer of the seat.
    selection: Option<Offer>,
    /// The selection changes that the display reported.
    changes: u64,
    /// The next selection event is the echo of a write of the client.
    echo: bool,
    /// The type requests of other programs for the owned source.
    sends: Vec<(String, OwnedFd)>,
    /// The display took the owned source away.
    cancelled: bool,
    /// The display ended the device: the client is no longer valid.
    finished: bool,
    /// The tag of the last round trip that the display answered.
    synced: u64,
}

impl State {
    /// End the echo of a write after its round trip.
    ///
    /// A display that sends the writer no event for its own selection
    /// leaves the flag set. The next selection of another program then
    /// still counts.
    fn settle_write(&mut self) {
        self.echo = false;
    }

    /// Take a new selection offer of the seat.
    fn select(&mut self, offer: Option<Offer>) {
        if let Some(old) = self.selection.take() {
            self.offers.remove(&old.id());
            old.destroy();
        }
        self.selection = offer;
        if std::mem::take(&mut self.echo) {
            return;
        }
        self.changes = self.changes.saturating_add(1);
    }
}

impl Dispatch<WlRegistry, GlobalListContents> for State {
    fn event(
        _state: &mut Self,
        _proxy: &WlRegistry,
        _event: <WlRegistry as Proxy>::Event,
        _data: &GlobalListContents,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<WlCallback, u64> for State {
    fn event(
        state: &mut Self,
        _proxy: &WlCallback,
        event: wl_callback::Event,
        tag: &u64,
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        if let wl_callback::Event::Done { .. } = event {
            state.synced = *tag;
        }
    }
}

delegate_noop!(State: ignore WlSeat);
delegate_noop!(State: ext_manager::ExtDataControlManagerV1);
delegate_noop!(State: wlr_manager::ZwlrDataControlManagerV1);

/// The device, offer, and source events of the ext protocol.
impl Dispatch<ext_device::ExtDataControlDeviceV1, ()> for State {
    fn event(
        state: &mut Self,
        _proxy: &ext_device::ExtDataControlDeviceV1,
        event: ext_device::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        match event {
            ext_device::Event::DataOffer { id } => {
                state.offers.insert(id.id(), Vec::new());
            }
            ext_device::Event::Selection { id } => state.select(id.map(Offer::Ext)),
            ext_device::Event::PrimarySelection { id: Some(offer) } => {
                state.offers.remove(&offer.id());
                offer.destroy();
            }
            ext_device::Event::Finished => state.finished = true,
            _ => {}
        }
    }

    event_created_child!(State, ext_device::ExtDataControlDeviceV1, [
        ext_device::EVT_DATA_OFFER_OPCODE => (ext_offer::ExtDataControlOfferV1, ()),
    ]);
}

impl Dispatch<ext_offer::ExtDataControlOfferV1, ()> for State {
    fn event(
        state: &mut Self,
        proxy: &ext_offer::ExtDataControlOfferV1,
        event: ext_offer::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        if let ext_offer::Event::Offer { mime_type } = event {
            state.offers.entry(proxy.id()).or_default().push(mime_type);
        }
    }
}

impl Dispatch<ext_source::ExtDataControlSourceV1, ()> for State {
    fn event(
        state: &mut Self,
        _proxy: &ext_source::ExtDataControlSourceV1,
        event: ext_source::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        match event {
            ext_source::Event::Send { mime_type, fd } => state.sends.push((mime_type, fd)),
            ext_source::Event::Cancelled => state.cancelled = true,
            _ => {}
        }
    }
}

/// The device, offer, and source events of the wlr protocol.
impl Dispatch<wlr_device::ZwlrDataControlDeviceV1, ()> for State {
    fn event(
        state: &mut Self,
        _proxy: &wlr_device::ZwlrDataControlDeviceV1,
        event: wlr_device::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        match event {
            wlr_device::Event::DataOffer { id } => {
                state.offers.insert(id.id(), Vec::new());
            }
            wlr_device::Event::Selection { id } => state.select(id.map(Offer::Wlr)),
            wlr_device::Event::PrimarySelection { id: Some(offer) } => {
                state.offers.remove(&offer.id());
                offer.destroy();
            }
            wlr_device::Event::Finished => state.finished = true,
            _ => {}
        }
    }

    event_created_child!(State, wlr_device::ZwlrDataControlDeviceV1, [
        wlr_device::EVT_DATA_OFFER_OPCODE => (wlr_offer::ZwlrDataControlOfferV1, ()),
    ]);
}

impl Dispatch<wlr_offer::ZwlrDataControlOfferV1, ()> for State {
    fn event(
        state: &mut Self,
        proxy: &wlr_offer::ZwlrDataControlOfferV1,
        event: wlr_offer::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        if let wlr_offer::Event::Offer { mime_type } = event {
            state.offers.entry(proxy.id()).or_default().push(mime_type);
        }
    }
}

impl Dispatch<wlr_source::ZwlrDataControlSourceV1, ()> for State {
    fn event(
        state: &mut Self,
        _proxy: &wlr_source::ZwlrDataControlSourceV1,
        event: wlr_source::Event,
        _data: &(),
        _conn: &Connection,
        _qh: &QueueHandle<Self>,
    ) {
        match event {
            wlr_source::Event::Send { mime_type, fd } => state.sends.push((mime_type, fd)),
            wlr_source::Event::Cancelled => state.cancelled = true,
            _ => {}
        }
    }
}

/// One item that the client owns.
#[derive(Debug, Clone)]
struct Owned {
    /// The type and the data.
    payload: Payload,
    /// The value of the origin mark.
    origin: String,
}

impl Owned {
    /// The data of one requested type, when the item holds it.
    fn data(&self, mime: &str) -> Option<&[u8]> {
        match self.payload.kind {
            ItemType::Text if TEXT_TYPES.contains(&mime) => Some(&self.payload.data),
            ItemType::Image if mime == IMAGE_MIME => Some(&self.payload.data),
            _ if mime == ORIGIN_MIME => Some(self.origin.as_bytes()),
            _ => None,
        }
    }

    /// The item as a read gives it.
    fn snapshot(&self) -> Snapshot {
        let mut snapshot = Snapshot {
            origin: Some(self.origin.clone()),
            ..Snapshot::default()
        };
        match self.payload.kind {
            ItemType::Text => snapshot.text = Some(self.payload.data.clone()),
            ItemType::Image => snapshot.image = Some(self.payload.data.clone()),
        }
        snapshot
    }
}

/// One answer to a paste request of another program.
///
/// The answer goes out in the event passes of the actor. A write never
/// blocks. A reader that takes nothing for [`SEND_WAIT`] loses its
/// answer.
#[derive(Debug)]
struct Transfer {
    /// The descriptor of the reader, in non-blocking mode.
    fd: OwnedFd,
    /// The data of the answer.
    data: Vec<u8>,
    /// The bytes that the reader took.
    sent: usize,
    /// The time at which the answer is given up without progress.
    deadline: Instant,
}

/// The state of an answer after one pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The reader took every byte.
    Done,
    /// The reader takes no more bytes now. A later pass goes on.
    Waiting,
    /// The reader is gone, or it took nothing for [`SEND_WAIT`].
    GivenUp,
}

impl Transfer {
    /// Start one answer.
    ///
    /// A write of the actor must never block, so the descriptor of the
    /// reader goes into non-blocking mode. A full buffer then ends the
    /// pass, and the next pass goes on. No byte is lost.
    fn start(fd: OwnedFd, data: Vec<u8>, now: Instant) -> Result<Self, PlatformError> {
        rustix::io::ioctl_fionbio(&fd, true).map_err(failed)?;
        Ok(Self {
            fd,
            data,
            sent: 0,
            deadline: now + SEND_WAIT,
        })
    }

    /// Write what the reader takes now, and give the state.
    fn advance(&mut self, now: Instant) -> Step {
        while let Some(rest) = self.data.get(self.sent..).filter(|rest| !rest.is_empty()) {
            match rustix::io::write(&self.fd, rest) {
                Ok(0) => return Step::GivenUp,
                Ok(written) => {
                    self.sent += written;
                    self.deadline = now + SEND_WAIT;
                }
                Err(rustix::io::Errno::INTR) => {}
                Err(rustix::io::Errno::AGAIN) if now < self.deadline => return Step::Waiting,
                Err(_) => return Step::GivenUp,
            }
        }
        Step::Done
    }
}

/// Map a Wayland error to a platform error with no clipboard content.
fn failed(error: impl std::fmt::Display) -> PlatformError {
    PlatformError::Failed(format!("wayland: {error}"))
}

/// Return true for the error of a socket that takes or gives nothing now.
fn would_block(error: &WaylandError) -> bool {
    matches!(error, WaylandError::Io(io) if io.kind() == std::io::ErrorKind::WouldBlock)
}

/// Send the requests that wait. A full socket is no error.
fn flush(queue: &EventQueue<State>) -> Result<(), PlatformError> {
    match queue.flush() {
        Err(error) if !would_block(&error) => Err(failed(error)),
        _ => Ok(()),
    }
}

/// Wait at most `wait` until the connection has data to read.
fn readable(fd: BorrowedFd<'_>, wait: Duration) -> Result<bool, PlatformError> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let timeout = Timespec::try_from(wait).map_err(failed)?;
    let mut fds = [PollFd::new(&fd, PollFlags::IN)];
    match poll(&mut fds, Some(&timeout)) {
        Ok(ready) => Ok(ready > 0),
        Err(rustix::io::Errno::INTR) => Ok(false),
        Err(error) => Err(failed(error)),
    }
}

/// Open the socket of one Wayland display.
///
/// An absolute display value is the socket path. Else the socket lies in
/// the runtime folder of the session.
fn open(display: &WaylandDisplay) -> Result<Connection, PlatformError> {
    let path = if display.display.starts_with('/') {
        std::path::PathBuf::from(&display.display)
    } else {
        let runtime = display
            .runtime_dir
            .clone()
            .or_else(default_runtime_dir)
            .ok_or(PlatformError::NoDisplay)?;
        std::path::Path::new(&runtime).join(&display.display)
    };
    let stream = UnixStream::connect(path).map_err(|_| PlatformError::NoDisplay)?;
    Connection::from_socket(stream).map_err(failed)
}

/// The runtime folder of the user of this process.
fn default_runtime_dir() -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let uid = std::fs::metadata("/proc/self").ok()?.uid();
    Some(format!("/run/user/{uid}"))
}

/// Read the data-control globals of one display.
///
/// The call binds nothing and reads no clipboard content.
pub fn globals(display: &WaylandDisplay) -> Result<Globals, PlatformError> {
    let conn = open(display)?;
    let (list, _queue) = registry_queue_init::<State>(&conn).map_err(failed)?;
    let mut globals = Globals::default();
    list.contents().with_list(|entries| {
        for entry in entries {
            match entry.interface.as_str() {
                "ext_data_control_manager_v1" => globals.ext = Some(entry.version),
                "zwlr_data_control_manager_v1" => globals.wlr = Some(entry.version),
                _ => {}
            }
        }
    });
    Ok(globals)
}

/// The data-control client of one display.
#[derive(Debug)]
pub struct Client {
    /// The connection to the display.
    conn: Connection,
    /// The event queue of the connection.
    queue: EventQueue<State>,
    /// The state of the events.
    state: State,
    /// The manager of the protocol.
    manager: Manager,
    /// The device of the seat.
    device: Device,
    /// The owned source and its item.
    owned: Option<(Source, Owned)>,
    /// The answers to other programs that still go out.
    transfers: Vec<Transfer>,
    /// The tag of the last round trip that the client sent.
    sync_sent: u64,
    /// The selection changes that an event pass already reported.
    ///
    /// A write also handles events in its round trip. A change there
    /// goes out with the next pass.
    reported: u64,
}

impl Client {
    /// Connect to one display and bind its data-control manager.
    ///
    /// A display with neither protocol gives nothing. The call blocks
    /// while the display answers. The caller bounds it.
    pub fn connect(display: &WaylandDisplay) -> Result<Option<Self>, PlatformError> {
        let conn = open(display)?;
        let (list, mut queue) = registry_queue_init::<State>(&conn).map_err(failed)?;
        let qh = queue.handle();
        let manager = if let Ok(manager) = list.bind(&qh, 1..=1, ()) {
            Manager::Ext(manager)
        } else if let Ok(manager) = list.bind(&qh, 1..=2, ()) {
            Manager::Wlr(manager)
        } else {
            return Ok(None);
        };
        let Ok(seat) = list.bind::<WlSeat, _, _>(&qh, 2..=2, ()) else {
            return Err(PlatformError::NoDisplay);
        };
        let device = match &manager {
            Manager::Ext(manager) => Device::Ext(manager.get_data_device(&seat, &qh, ())),
            Manager::Wlr(manager) => Device::Wlr(manager.get_data_device(&seat, &qh, ())),
        };
        let mut state = State::default();
        queue.roundtrip(&mut state).map_err(failed)?;
        // The selection at the connect is the start, not a change.
        let reported = state.changes;
        Ok(Some(Self {
            conn,
            queue,
            state,
            manager,
            device,
            owned: None,
            transfers: Vec::new(),
            sync_sent: 0,
            reported,
        }))
    }

    /// Make a round trip to the display, and wait [`SYNC_WAIT`] at most.
    ///
    /// The events that arrive meanwhile are handled. A display that does
    /// not answer in time fails the call.
    fn sync(&mut self) -> Result<(), PlatformError> {
        self.sync_sent = self.sync_sent.wrapping_add(1);
        let tag = self.sync_sent;
        let qh = self.queue.handle();
        self.conn.display().sync(&qh, tag);
        let deadline = Instant::now() + SYNC_WAIT;
        loop {
            self.queue
                .dispatch_pending(&mut self.state)
                .map_err(failed)?;
            if self.state.synced == tag {
                return Ok(());
            }
            if self.state.finished {
                return Err(failed("the display ended the device"));
            }
            flush(&self.queue)?;
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(failed("the display gave no answer"));
            }
            let Some(guard) = self.queue.prepare_read() else {
                continue;
            };
            if readable(guard.connection_fd(), left)? {
                match guard.read() {
                    Err(error) if !would_block(&error) => return Err(failed(error)),
                    _ => {}
                }
            }
        }
    }

    /// The protocol of the client: `ext-data-control` or
    /// `wlr-data-control`.
    pub fn protocol(&self) -> &'static str {
        match self.manager {
            Manager::Ext(_) => "ext-data-control",
            Manager::Wlr(_) => "wlr-data-control",
        }
    }

    /// Read the selection of the seat.
    ///
    /// While the client owns the selection it answers from its item. The
    /// caller runs an event pass first and counts its changes.
    pub fn read(&mut self) -> Result<Snapshot, PlatformError> {
        if self.state.finished {
            return Err(failed("the display ended the device"));
        }
        if let Some((_, owned)) = &self.owned {
            return Ok(owned.snapshot());
        }
        let Some(offer) = self.state.selection.clone() else {
            return Ok(Snapshot::default());
        };
        let types = self
            .state
            .offers
            .get(&offer.id())
            .cloned()
            .unwrap_or_default();
        let mut snapshot = Snapshot::default();
        if let Some(mime) = TEXT_TYPES
            .iter()
            .find(|mime| types.iter().any(|offered| offered == *mime))
        {
            snapshot.text = Some(self.receive(&offer, mime)?);
        }
        if types.iter().any(|offered| offered == IMAGE_MIME) {
            snapshot.image = Some(self.receive(&offer, IMAGE_MIME)?);
        }
        if types.iter().any(|offered| offered == ORIGIN_MIME) {
            snapshot.origin = origin_from_mark(&self.receive(&offer, ORIGIN_MIME)?);
        }
        let mut hint = None;
        if types.iter().any(|offered| offered == KDE_HINT_MIME) {
            hint = Some(self.receive(&offer, KDE_HINT_MIME)?);
        }
        let marks = detect_marks(types.iter().map(String::as_str), || hint);
        snapshot.concealed = marks.concealed;
        snapshot.transient = marks.transient;
        Ok(snapshot)
    }

    /// Receive one type of the offer through two connected sockets.
    ///
    /// Each read waits [`ANSWER_WAIT`] at most for the owner.
    fn receive(&mut self, offer: &Offer, mime: &str) -> Result<Vec<u8>, PlatformError> {
        use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
        let (reader, writer) = socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(failed)?;
        let mut reader = UnixStream::from(reader);
        offer.receive(mime, writer.as_fd());
        drop(writer);
        self.queue.flush().map_err(failed)?;
        reader.set_read_timeout(Some(ANSWER_WAIT)).map_err(failed)?;
        let mut value = Vec::new();
        reader
            .read_to_end(&mut value)
            .map_err(|_| PlatformError::Busy)?;
        Ok(value)
    }

    /// Own the selection with one item and its origin mark.
    ///
    /// The call returns after a round trip: the display then holds the
    /// new source. The event passes serve it later.
    pub fn write(&mut self, item: &Payload, origin: &str) -> Result<(), PlatformError> {
        if self.state.finished {
            return Err(failed("the display ended the device"));
        }
        let qh = self.queue.handle();
        let source = match &self.manager {
            Manager::Ext(manager) => Source::Ext(manager.create_data_source(&qh, ())),
            Manager::Wlr(manager) => Source::Wlr(manager.create_data_source(&qh, ())),
        };
        match item.kind {
            ItemType::Text => TEXT_TYPES.iter().for_each(|mime| source.offer(mime)),
            ItemType::Image => source.offer(IMAGE_MIME),
        }
        source.offer(ORIGIN_MIME);
        match (&self.device, &source) {
            (Device::Ext(device), Source::Ext(inner)) => device.set_selection(Some(inner)),
            (Device::Wlr(device), Source::Wlr(inner)) => device.set_selection(Some(inner)),
            _ => return Err(failed("the source and the device differ")),
        }
        if let Some((old, _)) = self.owned.take() {
            old.destroy();
        }
        self.state.cancelled = false;
        self.state.echo = true;
        let owned = Owned {
            payload: item.clone(),
            origin: origin.to_string(),
        };
        self.owned = Some((source, owned));
        let synced = self.sync();
        self.state.settle_write();
        synced?;
        self.serve();
        if self.owned.is_none() {
            return Err(PlatformError::Busy);
        }
        Ok(())
    }

    /// Handle the events that wait now and return the selection changes.
    ///
    /// The count also holds the changes that a write handled since the
    /// last pass. An error means that the display is gone or ended the
    /// device.
    pub fn pump(&mut self) -> Result<u64, PlatformError> {
        flush(&self.queue)?;
        if let Some(guard) = self.queue.prepare_read() {
            match guard.read() {
                Err(error) if !would_block(&error) => return Err(failed(error)),
                _ => {}
            }
        }
        self.queue
            .dispatch_pending(&mut self.state)
            .map_err(failed)?;
        self.serve();
        if self.state.finished {
            return Err(failed("the display ended the device"));
        }
        let changes = self.state.changes.saturating_sub(self.reported);
        self.reported = self.state.changes;
        Ok(changes)
    }

    /// Answer the type requests of other programs, and drop a source
    /// that the display took away.
    ///
    /// Each answer goes out as far as its reader takes it now. The next
    /// pass goes on with the rest.
    fn serve(&mut self) {
        let now = Instant::now();
        for (mime, fd) in std::mem::take(&mut self.state.sends) {
            let data = self.owned.as_ref().and_then(|(_, owned)| owned.data(&mime));
            if let Some(data) = data
                && let Ok(transfer) = Transfer::start(fd, data.to_vec(), now)
            {
                self.transfers.push(transfer);
            }
        }
        self.transfers
            .retain_mut(|transfer| transfer.advance(Instant::now()) == Step::Waiting);
        if std::mem::take(&mut self.state.cancelled)
            && let Some((source, _)) = self.owned.take()
        {
            source.destroy();
        }
        let _ = self.queue.flush();
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        if let Some((source, _)) = self.owned.take() {
            source.destroy();
        }
        match &self.device {
            Device::Ext(device) => device.destroy(),
            Device::Wlr(device) => device.destroy(),
        }
        let _ = self.queue.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two connected sockets: the reader and the descriptor of the owner.
    fn connected() -> (UnixStream, OwnedFd) {
        use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
        let (reader, writer) = socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("two sockets");
        (UnixStream::from(reader), writer)
    }

    /// One message of the display: the object, the size and opcode, and
    /// the arguments.
    fn message(object: u32, opcode: u32, args: &[u8]) -> Vec<u8> {
        let size = u32::try_from(8 + args.len()).expect("a short message");
        let mut out = object.to_ne_bytes().to_vec();
        out.extend_from_slice(&((size << 16) | opcode).to_ne_bytes());
        out.extend_from_slice(args);
        out
    }

    /// One string argument of the wire format, with its padding.
    fn string_arg(value: &str) -> Vec<u8> {
        let len = u32::try_from(value.len() + 1).expect("a short string");
        let mut out = len.to_ne_bytes().to_vec();
        out.extend_from_slice(value.as_bytes());
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    /// A display that offers the ext data-control protocol to one client.
    ///
    /// It answers every round trip. A selection of the client gets its
    /// echo, then at once a selection of another program. The display
    /// ends when the client closes the connection.
    fn fake_display(stream: UnixStream) {
        serve_display(stream, &std::sync::atomic::AtomicU32::new(0));
    }

    /// The display of [`fake_display`]. It also names the data device of
    /// its client in `device_out`.
    fn serve_display(mut stream: UnixStream, device_out: &std::sync::atomic::AtomicU32) {
        use std::io::Write;
        const SEAT: u32 = 1;
        const MANAGER: u32 = 2;
        let mut registry = 0;
        let mut manager = 0;
        let mut device = 0;
        let mut next_offer: u32 = 0xff00_0000;
        let mut header = [0u8; 8];
        while stream.read_exact(&mut header).is_ok() {
            let [o0, o1, o2, o3, w0, w1, w2, w3] = header;
            let object = u32::from_ne_bytes([o0, o1, o2, o3]);
            let word = u32::from_ne_bytes([w0, w1, w2, w3]);
            let mut args = vec![0u8; usize::try_from(word >> 16).expect("a size") - 8];
            if stream.read_exact(&mut args).is_err() {
                return;
            }
            let arg = |index: usize| {
                let at = index * 4;
                u32::from_ne_bytes([args[at], args[at + 1], args[at + 2], args[at + 3]])
            };
            let mut out = Vec::new();
            match (object, word & 0xffff) {
                // The round trip: `done`, then the release of its id.
                (1, 0) => {
                    out.extend(message(arg(0), 0, &0u32.to_ne_bytes()));
                    out.extend(message(1, 1, &arg(0).to_ne_bytes()));
                }
                (1, 1) => {
                    registry = arg(0);
                    for (name, interface, version) in [
                        (SEAT, "wl_seat", 7u32),
                        (MANAGER, "ext_data_control_manager_v1", 1),
                    ] {
                        let mut global = name.to_ne_bytes().to_vec();
                        global.extend(string_arg(interface));
                        global.extend_from_slice(&version.to_ne_bytes());
                        out.extend(message(registry, 0, &global));
                    }
                }
                // A bind ends with the new id. The name selects the global.
                (object, 0) if object == registry => {
                    if arg(0) == MANAGER {
                        manager = arg(args.len() / 4 - 1);
                    }
                }
                (object, 1) if object == manager => {
                    device = arg(0);
                    device_out.store(device, std::sync::atomic::Ordering::SeqCst);
                }
                (object, 0) if object == device && arg(0) != 0 => {
                    for kind in ["echo", "foreign"] {
                        let offer = next_offer;
                        next_offer += 1;
                        out.extend(message(device, 0, &offer.to_ne_bytes()));
                        if kind == "foreign" {
                            out.extend(message(offer, 0, &string_arg(TEXT_MIME)));
                        }
                        out.extend(message(device, 1, &offer.to_ne_bytes()));
                    }
                }
                _ => {}
            }
            if stream.write_all(&out).is_err() {
                return;
            }
        }
    }

    /// A selection of another program reaches an event pass as one
    /// change within 250 ms. The passes come every
    /// [`crate::platform::PUMP_TICK`], as the actor gives them while a
    /// watch listens. Later passes count no more change.
    ///
    /// The time runs from the write of the event. The first pass after
    /// the event must count the change. A busy host can wake the test
    /// thread late from its sleep. That delay is not a delay of the
    /// client, so the 250 ms check takes it out. The wall time, with the
    /// late wake, must stay within the one second of a change to the
    /// Controller.
    ///
    /// Falsification: count no change in `State::select`. The count
    /// assertion goes RED.
    #[test]
    fn a_selection_of_another_program_raises_one_change() {
        use std::io::Write;
        use std::sync::atomic::{AtomicU32, Ordering};
        let dir = tempfile::tempdir().expect("a folder");
        let path = dir.path().join("display");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("a socket");
        let device = std::sync::Arc::new(AtomicU32::new(0));
        let (handle_tx, handle_rx) = std::sync::mpsc::channel();
        let display = {
            let device = std::sync::Arc::clone(&device);
            std::thread::spawn(move || {
                if let Ok((stream, _)) = listener.accept() {
                    let second = stream.try_clone().expect("a second handle");
                    let _ = handle_tx.send(second);
                    serve_display(stream, &device);
                }
            })
        };
        let display_name = WaylandDisplay {
            display: path.to_string_lossy().into_owned(),
            runtime_dir: None,
        };
        let mut client = Client::connect(&display_name)
            .expect("the connect")
            .expect("a client");
        assert_eq!(client.pump().expect("a pass"), 0, "no change at the start");
        let mut events = handle_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the display handle");
        let device = device.load(Ordering::SeqCst);
        assert_ne!(device, 0, "the client holds a data device");
        // Another program copies: a new offer with its type, then the
        // selection event of the seat. The display made no offer yet, so
        // the offer takes the first ID of the display range.
        let offer: u32 = 0xff00_0000;
        let mut out = message(device, 0, &offer.to_ne_bytes());
        out.extend(message(offer, 0, &string_arg(TEXT_MIME)));
        out.extend(message(device, 1, &offer.to_ne_bytes()));
        events.write_all(&out).expect("the selection event");
        let written = Instant::now();
        let mut changes = 0;
        let mut passes = 0;
        let mut late = Duration::ZERO;
        while changes == 0 && written.elapsed() < Duration::from_secs(5) {
            let asleep = Instant::now();
            std::thread::sleep(crate::platform::PUMP_TICK);
            late += asleep.elapsed().saturating_sub(crate::platform::PUMP_TICK);
            changes += client.pump().expect("a pass");
            passes += 1;
        }
        let wall = written.elapsed();
        let took = wall.saturating_sub(late);
        assert_eq!(changes, 1, "one change after {took:?}");
        assert!(
            wall <= Duration::from_secs(1),
            "{wall:?} of wall time after the event"
        );
        assert_eq!(passes, 1, "the first pass after the event counts it");
        assert!(
            took <= Duration::from_millis(250),
            "{took:?} after the event, {late:?} late wake"
        );
        for _ in 0..3 {
            assert_eq!(client.pump().expect("a pass"), 0, "the change counts once");
        }
        drop(client);
        drop(events);
        display.join().expect("the display ends");
    }

    /// A selection of another program inside the round trip of a write
    /// reaches the next event pass. The sequence then counts it.
    ///
    /// Falsification: count only the changes of the pass itself in
    /// `Client::pump`. The change of the round trip is then lost, and
    /// the count assertion goes RED.
    #[test]
    fn a_change_inside_a_write_reaches_the_next_pass() {
        let dir = tempfile::tempdir().expect("a folder");
        let path = dir.path().join("display");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("a socket");
        let display = std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                fake_display(stream);
            }
        });
        let display_name = WaylandDisplay {
            display: path.to_string_lossy().into_owned(),
            runtime_dir: None,
        };
        let mut client = Client::connect(&display_name)
            .expect("the connect")
            .expect("a client");
        assert_eq!(client.pump().expect("a pass"), 0, "no change at the start");
        let item = Payload {
            kind: ItemType::Text,
            data: b"hello".to_vec(),
        };
        client.write(&item, "abcdefghijkl").expect("the write");
        let mut changes = 0;
        for _ in 0..5 {
            changes += client.pump().expect("a pass");
        }
        assert_eq!(changes, 1, "the change of the round trip");
        drop(client);
        display.join().expect("the display ends");
    }

    /// An answer reaches a slow reader whole. A reader that takes
    /// nothing never blocks a pass, and the answer is given up after the
    /// bound.
    ///
    /// Falsification: leave the descriptor in blocking mode in
    /// `Transfer::start`. The pass of the silent reader blocks, and its
    /// time assertion goes RED. Count a full buffer as the end in
    /// `Transfer::advance`. The 1 MiB answer arrives cut and goes RED.
    #[test]
    fn answers_never_block_the_owner() {
        let data: Vec<u8> = (0..1u32 << 20).map(|n| (n % 251) as u8).collect();
        let (reader, writer) = connected();
        let mut transfer = Transfer::start(writer, data.clone(), Instant::now()).expect("start");
        let reading = std::thread::spawn(move || {
            let mut reader = reader;
            let mut got = Vec::new();
            reader.read_to_end(&mut got).map(|_| got)
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut step = Step::Waiting;
        while step == Step::Waiting && Instant::now() < deadline {
            step = transfer.advance(Instant::now());
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(step, Step::Done);
        drop(transfer);
        let got = reading.join().expect("the reader").expect("a read");
        assert!(
            got == data,
            "the reader got {} of {} bytes",
            got.len(),
            data.len()
        );

        let (silent, writer) = connected();
        let start = Instant::now();
        let mut transfer = Transfer::start(writer, data, start).expect("start");
        let (answer, answered) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            // Both passes take one clock, so the deadline of the first
            // pass lies before the second.
            let first = Instant::now();
            let step = transfer.advance(first);
            let took = first.elapsed();
            let late = transfer.advance(first + SEND_WAIT);
            let _ = answer.send((step, took, late));
        });
        let (step, took, late) = answered
            .recv_timeout(Duration::from_secs(5))
            .expect("a pass returns");
        assert_eq!(step, Step::Waiting);
        assert!(took < Duration::from_secs(1), "a pass took {took:?}");
        assert_eq!(late, Step::GivenUp);
        drop(silent);
    }

    /// The echo of a write ends with its round trip. The next selection
    /// of another program counts, also when the display sent no echo.
    ///
    /// Falsification: keep the flag in `State::settle_write`. The count
    /// assertion goes RED.
    #[test]
    fn a_write_leaves_no_echo_flag() {
        let mut state = State {
            echo: true,
            ..State::default()
        };
        state.select(None);
        assert_eq!(state.changes, 0, "the echo of the write");
        state.settle_write();
        state.select(None);
        assert_eq!(state.changes, 1);

        let mut state = State {
            echo: true,
            ..State::default()
        };
        state.settle_write();
        state.select(None);
        assert_eq!(state.changes, 1, "a display without an echo");
    }
}
