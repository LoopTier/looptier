//! The Wayland data-control client of the Linux clipboard.
//!
//! The client connects to the socket of the display session that the
//! lookup found. It never reads the display variables of the Service.
//! It binds the ext data-control manager, else the wlr one. A display
//! with neither protocol gives no client, and the caller tries X11.
//!
//! The client reads the selection offer of the seat and owns a data
//! source after a write. Its event passes answer the `send` requests of
//! other programs. The primary selection is never read or written.

use super::super::{
    IMAGE_MIME, KDE_HINT_MIME, ORIGIN_MIME, Payload, PlatformError, Snapshot, TEXT_MIME,
    detect_marks, origin_from_mark,
};
use super::WaylandDisplay;
use crate::clip_msg::ItemType;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;
use wayland_client::backend::ObjectId;
use wayland_client::globals::{GlobalListContents, registry_queue_init};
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
}

impl State {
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

/// Map a Wayland error to a platform error with no clipboard content.
fn failed(error: impl std::fmt::Display) -> PlatformError {
    PlatformError::Failed(format!("wayland: {error}"))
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
}

impl Client {
    /// Connect to one display and bind its data-control manager.
    ///
    /// A display with neither protocol gives nothing.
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
        Ok(Some(Self {
            queue,
            state,
            manager,
            device,
            owned: None,
        }))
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
        self.queue.roundtrip(&mut self.state).map_err(failed)?;
        self.serve();
        if self.owned.is_none() {
            return Err(PlatformError::Busy);
        }
        Ok(())
    }

    /// Handle the events that wait now and return the selection changes.
    pub fn pump(&mut self) -> u64 {
        let before = self.state.changes;
        let _ = self.queue.flush();
        if let Some(guard) = self.queue.prepare_read() {
            let _ = guard.read();
        }
        let _ = self.queue.dispatch_pending(&mut self.state);
        self.serve();
        self.state.changes.saturating_sub(before)
    }

    /// Answer the type requests of other programs, and drop a source
    /// that the display took away.
    fn serve(&mut self) {
        for (mime, fd) in std::mem::take(&mut self.state.sends) {
            let data = self.owned.as_ref().and_then(|(_, owned)| owned.data(&mime));
            if let Some(data) = data {
                let _ = std::fs::File::from(fd).write_all(data);
            }
        }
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
