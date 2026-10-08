//! The X11 client of the Linux clipboard.
//!
//! The client reads and owns the CLIPBOARD selection. It also works
//! through XWayland. The PRIMARY selection is never read or written.
//!
//! [`Client`] holds the logic of a read and a write. It makes every
//! selection call through [`SelectionOps`], so a test can record the
//! selection of each call. [`Live`] implements the calls over `x11rb`.
//! [`Answers`] holds the answers of the owner to other clients. An item
//! above the request limit of the server goes out in parts (`INCR`).

use super::super::{
    IMAGE_MIME, KDE_HINT_MIME, ORIGIN_MIME, Payload, PlatformError, Snapshot, TEXT_MIME,
    detect_marks, origin_from_mark,
};
use crate::clip_msg::ItemType;
use std::time::{Duration, Instant};
use x11rb::connection::{Connection as _, RequestConnection as _};
use x11rb::protocol::Event;
use x11rb::protocol::xfixes::{ConnectionExt as _, SelectionEventMask};
use x11rb::protocol::xproto::{
    self, Atom, AtomEnum, ChangeWindowAttributesAux, ConnectionExt as _, CreateWindowAux,
    EventMask, PropMode, Property, SelectionNotifyEvent, SelectionRequestEvent, Window,
    WindowClass,
};
use x11rb::reexports::x11rb_protocol::parse_display::parse_display;
use x11rb::reexports::x11rb_protocol::xauth::Family;
use x11rb::rust_connection::{DefaultStream, RustConnection};
use x11rb::wrapper::ConnectionExt as _;

/// The longest wait for one answer of the owner of the selection.
const ANSWER_WAIT: Duration = Duration::from_secs(2);

/// The pause between two polls of the connection while a read waits.
const POLL_PAUSE: Duration = Duration::from_millis(2);

/// The largest authority file that the client reads, in bytes.
const MAX_XAUTHORITY_BYTES: u64 = 1 << 20;

/// The name of the X11 authority method that the client uses.
const MIT_MAGIC_COOKIE: &[u8] = b"MIT-MAGIC-COOKIE-1";

/// The X11 type of UTF-8 text that older programs use.
const UTF8_STRING: &str = "UTF8_STRING";

/// The bytes of a `ChangeProperty` request around its data, with the
/// longer length field of BIG-REQUESTS.
const CHANGE_PROPERTY_HEADER: usize = 28;

/// The largest part of an answer in parts, in bytes.
const INCR_PART: usize = 1 << 20;

/// The atoms of the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Atoms {
    /// The CLIPBOARD selection: the only selection of the client.
    pub clipboard: Atom,
    /// The list of the types of a selection.
    pub targets: Atom,
    /// The transfer of a large value in parts.
    pub incr: Atom,
    /// The property that receives each answer.
    pub property: Atom,
    /// `text/plain;charset=utf-8`.
    pub text: Atom,
    /// `UTF8_STRING`.
    pub utf8_string: Atom,
    /// `image/png`.
    pub image: Atom,
    /// The origin mark.
    pub origin: Atom,
    /// The password manager hint.
    pub hint: Atom,
}

/// One item that the client owns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owned {
    /// The type and the data.
    pub payload: Payload,
    /// The value of the origin mark.
    pub origin: String,
}

impl Owned {
    /// The data of one target, when the item holds it.
    fn data(&self, atoms: &Atoms, target: Atom) -> Option<&[u8]> {
        match self.payload.kind {
            ItemType::Text if target == atoms.text || target == atoms.utf8_string => {
                Some(&self.payload.data)
            }
            ItemType::Image if target == atoms.image => Some(&self.payload.data),
            _ if target == atoms.origin => Some(self.origin.as_bytes()),
            _ => None,
        }
    }

    /// The targets of the item, `TARGETS` first.
    fn targets(&self, atoms: &Atoms) -> Vec<Atom> {
        let mut targets = vec![atoms.targets];
        match self.payload.kind {
            ItemType::Text => targets.extend([atoms.text, atoms.utf8_string]),
            ItemType::Image => targets.push(atoms.image),
        }
        targets.push(atoms.origin);
        targets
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

/// What one event pass of the connection saw.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Pumped {
    /// Another client took the selection this many times.
    pub changes: u64,
    /// The client lost the selection that it owned.
    pub lost: bool,
    /// The connection failed: the display is gone.
    pub broken: bool,
}

/// One request of another client for the selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    /// The time of the request.
    pub time: u32,
    /// The window of the client that asks.
    pub requestor: Window,
    /// The selection of the request.
    pub selection: Atom,
    /// The type that the client asks for.
    pub target: Atom,
    /// The property that receives the answer, or `NONE`.
    pub property: Atom,
}

impl From<&SelectionRequestEvent> for Request {
    fn from(event: &SelectionRequestEvent) -> Self {
        Self {
            time: event.time,
            requestor: event.requestor,
            selection: event.selection,
            target: event.target,
            property: event.property,
        }
    }
}

/// The calls of the owner that answer other clients.
pub trait OwnerWire {
    /// The largest request that the server takes, in bytes.
    fn max_request_bytes(&self) -> usize;

    /// Replace one property of a window with 8-bit data.
    fn put8(
        &mut self,
        window: Window,
        property: Atom,
        kind: Atom,
        data: &[u8],
    ) -> Result<(), PlatformError>;

    /// Replace one property of a window with 32-bit data.
    fn put32(
        &mut self,
        window: Window,
        property: Atom,
        kind: Atom,
        data: &[u32],
    ) -> Result<(), PlatformError>;

    /// Watch the property changes of a window of another client, or
    /// stop.
    fn watch(&mut self, window: Window, on: bool);

    /// Tell the client the property of its answer, or `NONE`.
    fn notify(&mut self, request: &Request, property: Atom);
}

/// One answer that goes out in parts.
#[derive(Debug)]
struct Incr {
    /// The window of the client that asked.
    window: Window,
    /// The property that receives each part.
    property: Atom,
    /// The type of the data.
    target: Atom,
    /// The data of the answer.
    data: Vec<u8>,
    /// The bytes that went out.
    sent: usize,
    /// The size of one part.
    part: usize,
    /// The time at which the answer is given up without progress.
    deadline: Instant,
}

/// The answers of the owner to other clients.
///
/// An item that fits one request goes out at once. A larger item goes
/// out in parts. The owner sends the next part each time the client
/// deletes the property. An empty part ends the answer.
#[derive(Debug, Default)]
pub struct Answers {
    /// The answers in parts that still go out.
    parts: Vec<Incr>,
}

impl Answers {
    /// Answer one request from the owned item.
    pub fn answer(
        &mut self,
        wire: &mut impl OwnerWire,
        atoms: &Atoms,
        request: &Request,
        owned: Option<&Owned>,
        now: Instant,
    ) {
        let property = if request.property == x11rb::NONE {
            request.target
        } else {
            request.property
        };
        // A new request on the property of an answer in parts ends that
        // answer. A later delete then sends no part of the old item.
        let before = self.parts.len();
        self.parts
            .retain(|incr| (incr.window, incr.property) != (request.requestor, property));
        if self.parts.len() != before {
            self.unwatch(wire, request.requestor);
        }
        let served = match owned {
            Some(item) if request.selection == atoms.clipboard => {
                if request.target == atoms.targets {
                    let targets = item.targets(atoms);
                    wire.put32(request.requestor, property, AtomEnum::ATOM.into(), &targets)
                        .is_ok()
                } else if let Some(data) = item.data(atoms, request.target) {
                    let limit = wire
                        .max_request_bytes()
                        .saturating_sub(CHANGE_PROPERTY_HEADER);
                    if data.len() <= limit {
                        wire.put8(request.requestor, property, request.target, data)
                            .is_ok()
                    } else {
                        let incr = Incr {
                            window: request.requestor,
                            property,
                            target: request.target,
                            data: data.to_vec(),
                            sent: 0,
                            part: limit.clamp(1, INCR_PART),
                            deadline: now + ANSWER_WAIT,
                        };
                        self.start(wire, atoms, incr)
                    }
                } else {
                    false
                }
            }
            _ => false,
        };
        wire.notify(request, if served { property } else { x11rb::NONE });
    }

    /// Announce an answer in parts: the `INCR` property holds its size.
    fn start(&mut self, wire: &mut impl OwnerWire, atoms: &Atoms, incr: Incr) -> bool {
        wire.watch(incr.window, true);
        let size = u32::try_from(incr.data.len()).unwrap_or(u32::MAX);
        if wire
            .put32(incr.window, incr.property, atoms.incr, &[size])
            .is_err()
        {
            self.unwatch(wire, incr.window);
            return false;
        }
        self.parts.push(incr);
        true
    }

    /// Send the next part: the client deleted the property.
    pub fn deleted(
        &mut self,
        wire: &mut impl OwnerWire,
        window: Window,
        property: Atom,
        now: Instant,
    ) {
        let Some(index) = self
            .parts
            .iter()
            .position(|incr| incr.window == window && incr.property == property)
        else {
            return;
        };
        let incr = &mut self.parts[index];
        let end = incr.sent.saturating_add(incr.part).min(incr.data.len());
        let part = incr.data.get(incr.sent..end).unwrap_or_default();
        let sent = wire.put8(window, property, incr.target, part).is_ok();
        if sent && !part.is_empty() {
            incr.sent = end;
            incr.deadline = now + ANSWER_WAIT;
            return;
        }
        // The empty part ends the answer. A failed part gives it up.
        self.parts.swap_remove(index);
        self.unwatch(wire, window);
    }

    /// Give up the answers whose client took no part for [`ANSWER_WAIT`].
    pub fn expire(&mut self, wire: &mut impl OwnerWire, now: Instant) {
        let (late, keep): (Vec<Incr>, Vec<Incr>) = std::mem::take(&mut self.parts)
            .into_iter()
            .partition(|incr| now >= incr.deadline);
        self.parts = keep;
        for incr in late {
            self.unwatch(wire, incr.window);
        }
    }

    /// Stop the watch of a window when no answer to it goes out.
    fn unwatch(&self, wire: &mut impl OwnerWire, window: Window) {
        if !self.parts.iter().any(|incr| incr.window == window) {
            wire.watch(window, false);
        }
    }
}

/// The selection calls of the client.
///
/// Every call names its selection. The client passes CLIPBOARD only.
pub trait SelectionOps {
    /// The atoms of the connection.
    fn atoms(&self) -> Atoms;

    /// The window of the client.
    fn window(&self) -> Window;

    /// The owner of a selection.
    fn owner(&mut self, selection: Atom) -> Result<Window, PlatformError>;

    /// Make the window of the client the owner of a selection.
    fn take(&mut self, selection: Atom) -> Result<(), PlatformError>;

    /// Ask the owner of a selection for one target and wait for the
    /// value. No value gives nothing.
    fn convert(&mut self, selection: Atom, target: Atom) -> Result<Option<Vec<u8>>, PlatformError>;

    /// The name of an atom.
    fn atom_name(&mut self, atom: Atom) -> Option<String>;

    /// Handle the events that wait now. The owned item answers the
    /// requests of other clients.
    fn pump(&mut self, owned: Option<&Owned>) -> Pumped;
}

/// The X11 logic of a read and a write over one set of selection calls.
#[derive(Debug)]
pub struct Client<O> {
    /// The selection calls.
    ops: O,
    /// The item that the client owns, until another client takes it.
    owned: Option<Owned>,
}

impl<O: SelectionOps> Client<O> {
    /// Build the client over its selection calls.
    pub fn new(ops: O) -> Self {
        Self { ops, owned: None }
    }

    /// Give the selection calls back (test hook).
    #[cfg(test)]
    pub fn into_ops(self) -> O {
        self.ops
    }

    /// Return true while the client owns an item (test hook).
    #[cfg(test)]
    pub fn owns(&self) -> bool {
        self.owned.is_some()
    }

    /// Read the item of the CLIPBOARD selection.
    ///
    /// While the client owns the selection it answers from its item. A
    /// value that is not UTF-8 text stays as it is: the Service checks
    /// it.
    pub fn read(&mut self) -> Result<Snapshot, PlatformError> {
        let atoms = self.ops.atoms();
        let owner = self.ops.owner(atoms.clipboard)?;
        if owner == x11rb::NONE {
            return Ok(Snapshot::default());
        }
        if owner == self.ops.window()
            && let Some(owned) = &self.owned
        {
            return Ok(owned.snapshot());
        }
        let list = self
            .ops
            .convert(atoms.clipboard, atoms.targets)?
            .unwrap_or_default();
        let targets: Vec<Atom> = list
            .as_chunks::<4>()
            .0
            .iter()
            .map(|four| u32::from_ne_bytes(*four))
            .collect();
        let mut snapshot = Snapshot::default();
        let text_target = [atoms.text, atoms.utf8_string]
            .into_iter()
            .find(|atom| targets.contains(atom));
        if let Some(target) = text_target {
            snapshot.text = self.ops.convert(atoms.clipboard, target)?;
        }
        if targets.contains(&atoms.image) {
            snapshot.image = self.ops.convert(atoms.clipboard, atoms.image)?;
        }
        if targets.contains(&atoms.origin) {
            snapshot.origin = self
                .ops
                .convert(atoms.clipboard, atoms.origin)?
                .and_then(|value| origin_from_mark(&value));
        }
        let names: Vec<String> = targets
            .iter()
            .filter(|atom| **atom == atoms.hint)
            .filter_map(|atom| self.ops.atom_name(*atom))
            .collect();
        let mut hint = None;
        if targets.contains(&atoms.hint) {
            hint = self.ops.convert(atoms.clipboard, atoms.hint)?;
        }
        let marks = detect_marks(names.iter().map(String::as_str), || hint);
        snapshot.concealed = marks.concealed;
        snapshot.transient = marks.transient;
        Ok(snapshot)
    }

    /// Own the CLIPBOARD selection with one item and its origin mark.
    ///
    /// The call returns after the server names the client as the owner.
    /// The client then serves the item in its event passes.
    pub fn write(&mut self, item: &Payload, origin: &str) -> Result<(), PlatformError> {
        let atoms = self.ops.atoms();
        self.owned = Some(Owned {
            payload: item.clone(),
            origin: origin.to_string(),
        });
        self.ops.take(atoms.clipboard)?;
        if self.ops.owner(atoms.clipboard)? != self.ops.window() {
            self.owned = None;
            return Err(PlatformError::Busy);
        }
        Ok(())
    }

    /// Handle the events that wait now and return the selection changes.
    ///
    /// An error means that the connection to the display failed.
    pub fn pump(&mut self) -> Result<u64, PlatformError> {
        let pumped = self.ops.pump(self.owned.as_ref());
        if pumped.lost {
            self.owned = None;
        }
        if pumped.broken {
            return Err(failed("the connection to the display failed"));
        }
        Ok(pumped.changes)
    }
}

/// The selection calls over one `x11rb` connection.
#[derive(Debug)]
pub struct Live {
    /// The connection to the X server.
    conn: RustConnection,
    /// The window of the client.
    window: Window,
    /// The atoms of the client.
    atoms: Atoms,
    /// The events that a read set aside for the next pass.
    later: Vec<Event>,
    /// The answers to other clients that go out in parts.
    answers: Answers,
}

/// The owner calls over one `x11rb` connection.
struct Wire<'a>(&'a RustConnection);

impl OwnerWire for Wire<'_> {
    fn max_request_bytes(&self) -> usize {
        self.0.maximum_request_bytes()
    }

    fn put8(
        &mut self,
        window: Window,
        property: Atom,
        kind: Atom,
        data: &[u8],
    ) -> Result<(), PlatformError> {
        self.0
            .change_property8(PropMode::REPLACE, window, property, kind, data)
            .map(drop)
            .map_err(failed)
    }

    fn put32(
        &mut self,
        window: Window,
        property: Atom,
        kind: Atom,
        data: &[u32],
    ) -> Result<(), PlatformError> {
        self.0
            .change_property32(PropMode::REPLACE, window, property, kind, data)
            .map(drop)
            .map_err(failed)
    }

    fn watch(&mut self, window: Window, on: bool) {
        let mask = if on {
            EventMask::PROPERTY_CHANGE
        } else {
            EventMask::NO_EVENT
        };
        let aux = ChangeWindowAttributesAux::new().event_mask(mask);
        let _ = self.0.change_window_attributes(window, &aux);
    }

    fn notify(&mut self, request: &Request, property: Atom) {
        let notify = SelectionNotifyEvent {
            response_type: xproto::SELECTION_NOTIFY_EVENT,
            sequence: 0,
            time: request.time,
            requestor: request.requestor,
            selection: request.selection,
            target: request.target,
            property,
        };
        let _ = self
            .0
            .send_event(false, request.requestor, EventMask::NO_EVENT, notify);
    }
}

/// Map an `x11rb` error to a platform error with no clipboard content.
fn failed(error: impl std::fmt::Display) -> PlatformError {
    PlatformError::Failed(format!("x11: {error}"))
}

impl Live {
    /// Connect to one X11 display with its authority file.
    ///
    /// The client reads the authority file itself, so the environment of
    /// the Service needs no display variable. The call blocks while the
    /// display answers. The caller bounds it.
    pub fn connect(display: &str, xauthority: Option<&str>) -> Result<Self, PlatformError> {
        let parsed = parse_display(Some(display)).map_err(|_| PlatformError::NoDisplay)?;
        let screen = usize::from(parsed.screen);
        let mut conn = None;
        for address in parsed.connect_instruction() {
            let Ok((stream, (family, peer))) = DefaultStream::connect(&address) else {
                continue;
            };
            let (name, data) = xauthority
                .and_then(|path| cookie(std::path::Path::new(path), family, &peer, parsed.display))
                .unwrap_or_default();
            match RustConnection::connect_to_stream_with_auth_info(stream, screen, name, data) {
                Ok(found) => {
                    conn = Some(found);
                    break;
                }
                Err(_) => continue,
            }
        }
        let conn = conn.ok_or(PlatformError::NoDisplay)?;
        let root = conn
            .setup()
            .roots
            .get(screen)
            .map(|root| root.root)
            .ok_or(PlatformError::NoDisplay)?;
        let window = conn.generate_id().map_err(failed)?;
        let aux = CreateWindowAux::new().event_mask(EventMask::PROPERTY_CHANGE);
        conn.create_window(
            x11rb::COPY_DEPTH_FROM_PARENT,
            window,
            root,
            0,
            0,
            1,
            1,
            0,
            WindowClass::INPUT_ONLY,
            x11rb::COPY_FROM_PARENT,
            &aux,
        )
        .map_err(failed)?;
        let atoms = intern_atoms(&conn)?;
        conn.xfixes_query_version(5, 0)
            .map_err(failed)?
            .reply()
            .map_err(failed)?;
        conn.xfixes_select_selection_input(
            window,
            atoms.clipboard,
            SelectionEventMask::SET_SELECTION_OWNER
                | SelectionEventMask::SELECTION_WINDOW_DESTROY
                | SelectionEventMask::SELECTION_CLIENT_CLOSE,
        )
        .map_err(failed)?;
        conn.flush().map_err(failed)?;
        Ok(Self {
            conn,
            window,
            atoms,
            later: Vec::new(),
            answers: Answers::default(),
        })
    }

    /// Wait for the next event that `wanted` accepts.
    ///
    /// Every other event waits for the next pass. The wait ends after
    /// [`ANSWER_WAIT`] without such an event.
    fn wait_for(&mut self, wanted: impl Fn(&Event) -> bool) -> Result<Event, PlatformError> {
        let deadline = Instant::now() + ANSWER_WAIT;
        loop {
            match self.conn.poll_for_event().map_err(failed)? {
                Some(event) if wanted(&event) => return Ok(event),
                Some(event) => self.later.push(event),
                None if Instant::now() >= deadline => return Err(PlatformError::Busy),
                None => std::thread::sleep(POLL_PAUSE),
            }
        }
    }

    /// Read and delete the answer property of the window.
    fn take_property(&mut self) -> Result<(Atom, Vec<u8>), PlatformError> {
        let reply = self
            .conn
            .get_property(
                true,
                self.window,
                self.atoms.property,
                AtomEnum::ANY,
                0,
                u32::MAX / 4,
            )
            .map_err(failed)?
            .reply()
            .map_err(failed)?;
        Ok((reply.type_, reply.value))
    }

    /// Read a value that the owner sends in parts.
    fn take_parts(&mut self) -> Result<Vec<u8>, PlatformError> {
        let mut value = Vec::new();
        loop {
            let (window, property) = (self.window, self.atoms.property);
            self.wait_for(|event| {
                matches!(event, Event::PropertyNotify(notify)
                    if notify.window == window
                        && notify.atom == property
                        && notify.state == Property::NEW_VALUE)
            })?;
            let (_, part) = self.take_property()?;
            if part.is_empty() {
                return Ok(value);
            }
            value.extend_from_slice(&part);
        }
    }

    /// Handle one event of a pass.
    fn handle(&mut self, event: &Event, owned: Option<&Owned>, pumped: &mut Pumped) {
        let now = Instant::now();
        match event {
            Event::SelectionRequest(request) => self.answers.answer(
                &mut Wire(&self.conn),
                &self.atoms,
                &Request::from(request),
                owned,
                now,
            ),
            Event::PropertyNotify(notify)
                if notify.state == Property::DELETE && notify.window != self.window =>
            {
                self.answers
                    .deleted(&mut Wire(&self.conn), notify.window, notify.atom, now);
            }
            _ => note_selection(event, &self.atoms, self.window, pumped),
        }
    }
}

/// Note one selection event of the server in a pass.
///
/// A `SelectionClear` of CLIPBOARD tells that another client took the
/// selection: the client lost its item. An XFixes notice of another
/// owner counts as one change.
fn note_selection(event: &Event, atoms: &Atoms, window: Window, pumped: &mut Pumped) {
    match event {
        Event::SelectionClear(clear) if clear.selection == atoms.clipboard => {
            pumped.lost = true;
        }
        Event::XfixesSelectionNotify(notify)
            if notify.selection == atoms.clipboard && notify.owner != window =>
        {
            pumped.changes += 1;
        }
        _ => {}
    }
}

impl SelectionOps for Live {
    fn atoms(&self) -> Atoms {
        self.atoms
    }

    fn window(&self) -> Window {
        self.window
    }

    fn owner(&mut self, selection: Atom) -> Result<Window, PlatformError> {
        Ok(self
            .conn
            .get_selection_owner(selection)
            .map_err(failed)?
            .reply()
            .map_err(failed)?
            .owner)
    }

    fn take(&mut self, selection: Atom) -> Result<(), PlatformError> {
        self.conn
            .set_selection_owner(self.window, selection, x11rb::CURRENT_TIME)
            .map_err(failed)?;
        self.conn.flush().map_err(failed)
    }

    fn convert(&mut self, selection: Atom, target: Atom) -> Result<Option<Vec<u8>>, PlatformError> {
        self.conn
            .convert_selection(
                self.window,
                selection,
                target,
                self.atoms.property,
                x11rb::CURRENT_TIME,
            )
            .map_err(failed)?;
        self.conn.flush().map_err(failed)?;
        let window = self.window;
        let event = self.wait_for(|event| {
            matches!(event, Event::SelectionNotify(notify)
                if notify.requestor == window && notify.selection == selection && notify.target == target)
        })?;
        let Event::SelectionNotify(notify) = event else {
            return Ok(None);
        };
        if notify.property == x11rb::NONE {
            return Ok(None);
        }
        let (kind, value) = self.take_property()?;
        if kind == self.atoms.incr {
            return self.take_parts().map(Some);
        }
        Ok(Some(value))
    }

    fn atom_name(&mut self, atom: Atom) -> Option<String> {
        let reply = self.conn.get_atom_name(atom).ok()?.reply().ok()?;
        String::from_utf8(reply.name).ok()
    }

    fn pump(&mut self, owned: Option<&Owned>) -> Pumped {
        let mut pumped = Pumped::default();
        for event in std::mem::take(&mut self.later) {
            self.handle(&event, owned, &mut pumped);
        }
        loop {
            match self.conn.poll_for_event() {
                Ok(Some(event)) => self.handle(&event, owned, &mut pumped),
                Ok(None) => break,
                Err(_) => {
                    pumped.broken = true;
                    break;
                }
            }
        }
        self.answers.expire(&mut Wire(&self.conn), Instant::now());
        if self.conn.flush().is_err() {
            pumped.broken = true;
        }
        pumped
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        let _ = self.conn.destroy_window(self.window);
        let _ = self.conn.flush();
    }
}

/// Intern every atom of the client in one round trip.
fn intern_atoms(conn: &RustConnection) -> Result<Atoms, PlatformError> {
    let names: [&[u8]; 9] = [
        b"CLIPBOARD",
        b"TARGETS",
        b"INCR",
        b"LOOPTIER_SELECTION",
        TEXT_MIME.as_bytes(),
        UTF8_STRING.as_bytes(),
        IMAGE_MIME.as_bytes(),
        ORIGIN_MIME.as_bytes(),
        KDE_HINT_MIME.as_bytes(),
    ];
    let mut cookies = Vec::with_capacity(names.len());
    for name in names {
        cookies.push(conn.intern_atom(false, name).map_err(failed)?);
    }
    let mut atoms = Vec::with_capacity(names.len());
    for cookie in cookies {
        atoms.push(cookie.reply().map_err(failed)?.atom);
    }
    let [
        clipboard,
        targets,
        incr,
        property,
        text,
        utf8_string,
        image,
        origin,
        hint,
    ] = atoms[..]
    else {
        return Err(failed("an atom is missing"));
    };
    Ok(Atoms {
        clipboard,
        targets,
        incr,
        property,
        text,
        utf8_string,
        image,
        origin,
        hint,
    })
}

/// Find the authority cookie of one display in an authority file.
///
/// The match follows libXau: the family and the address match, or one
/// side is the wildcard family. The display number matches, or the
/// entry names none. Only the MIT cookie method counts.
pub fn cookie(
    path: &std::path::Path,
    family: Family,
    address: &[u8],
    display: u16,
) -> Option<(Vec<u8>, Vec<u8>)> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_XAUTHORITY_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    let number = display.to_string();
    let mut rest = &bytes[..];
    while rest.len() >= 2 {
        let entry_family = Family::from(u16::from_be_bytes([rest[0], rest[1]]));
        rest = &rest[2..];
        let mut fields = [&[][..]; 4];
        for field in &mut fields {
            let (value, after) = counted(rest)?;
            *field = value;
            rest = after;
        }
        let [entry_address, entry_number, name, data] = fields;
        let address_matches = entry_family == Family::WILD
            || family == Family::WILD
            || (entry_family == family && entry_address == address);
        let number_matches = entry_number.is_empty() || entry_number == number.as_bytes();
        if address_matches && number_matches && name == MIT_MAGIC_COOKIE {
            return Some((name.to_vec(), data.to_vec()));
        }
    }
    None
}

/// Split one counted field off the front of an authority entry.
fn counted(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let length = usize::from(u16::from_be_bytes([*bytes.first()?, *bytes.get(1)?]));
    let value = bytes.get(2..2 + length)?;
    Some((value, &bytes[2 + length..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    /// The atoms of the cases.
    const ATOMS: Atoms = Atoms {
        clipboard: 69,
        targets: 70,
        incr: 71,
        property: 72,
        text: 73,
        utf8_string: 74,
        image: 75,
        origin: 76,
        hint: 77,
    };

    /// The request limit of XWayland, in bytes.
    const XWAYLAND_MAX_REQUEST: usize = 16_777_212;

    /// The window and the property of the client that asks.
    const REQUESTOR: (Window, Atom) = (900, 901);

    /// The server side of the owner calls. It keeps the properties of
    /// the client that asks. It refuses a request above its limit.
    #[derive(Debug, Default)]
    struct FakeWire {
        /// The request limit, in bytes.
        max: usize,
        /// The type and the bytes of each property.
        properties: HashMap<(Window, Atom), (Atom, Vec<u8>)>,
        /// The windows whose property changes the owner watches.
        watched: HashSet<Window>,
        /// Each notification: the request and its property.
        notified: Vec<(Request, Atom)>,
    }

    impl FakeWire {
        /// Read and delete one property, as the client that asks does.
        fn take(&mut self, (window, property): (Window, Atom)) -> Option<(Atom, Vec<u8>)> {
            self.properties.remove(&(window, property))
        }

        /// Store one property, or refuse a request above the limit.
        fn store(
            &mut self,
            key: (Window, Atom),
            kind: Atom,
            data: Vec<u8>,
        ) -> Result<(), PlatformError> {
            if data.len() + CHANGE_PROPERTY_HEADER > self.max {
                return Err(failed("the request exceeds the server limit"));
            }
            self.properties.insert(key, (kind, data));
            Ok(())
        }
    }

    impl OwnerWire for FakeWire {
        fn max_request_bytes(&self) -> usize {
            self.max
        }

        fn put8(
            &mut self,
            window: Window,
            property: Atom,
            kind: Atom,
            data: &[u8],
        ) -> Result<(), PlatformError> {
            self.store((window, property), kind, data.to_vec())
        }

        fn put32(
            &mut self,
            window: Window,
            property: Atom,
            kind: Atom,
            data: &[u32],
        ) -> Result<(), PlatformError> {
            let bytes = data.iter().flat_map(|value| value.to_ne_bytes()).collect();
            self.store((window, property), kind, bytes)
        }

        fn watch(&mut self, window: Window, on: bool) {
            if on {
                self.watched.insert(window);
            } else {
                self.watched.remove(&window);
            }
        }

        fn notify(&mut self, request: &Request, property: Atom) {
            self.notified.push((*request, property));
        }
    }

    /// A request of the client for one target.
    fn request(target: Atom) -> Request {
        Request {
            time: 0,
            requestor: REQUESTOR.0,
            selection: ATOMS.clipboard,
            target,
            property: REQUESTOR.1,
        }
    }

    /// A text item that the owner holds.
    fn owned(data: Vec<u8>) -> Owned {
        Owned {
            payload: Payload {
                kind: ItemType::Text,
                data,
            },
            origin: "abcdefghijkl".to_string(),
        }
    }

    /// An item of 20 MiB is above the request limit of XWayland. The
    /// owner announces its size in an `INCR` property and sends a part
    /// each time the client deletes the property. An empty part ends
    /// the answer, and the client then holds every byte. A small item
    /// goes in one property. A client that stops taking parts loses
    /// the answer after the bound.
    ///
    /// Falsification: put every item in one property in
    /// `Answers::answer`. The server refuses the large item, and the
    /// notification assertion goes RED.
    #[test]
    fn large_items_go_in_parts() {
        let mut wire = FakeWire {
            max: XWAYLAND_MAX_REQUEST,
            ..FakeWire::default()
        };
        let data: Vec<u8> = (0..20u32 << 20).map(|n| (n % 251) as u8).collect();
        let large = owned(data.clone());
        let mut answers = Answers::default();
        let now = Instant::now();
        answers.answer(&mut wire, &ATOMS, &request(ATOMS.text), Some(&large), now);
        assert_eq!(wire.notified, [(request(ATOMS.text), REQUESTOR.1)]);
        let (kind, size) = wire.take(REQUESTOR).expect("the INCR property");
        assert_eq!(kind, ATOMS.incr);
        assert_eq!(size, (20u32 << 20).to_ne_bytes());
        assert!(wire.watched.contains(&REQUESTOR.0), "the owner watches");
        let mut got = Vec::new();
        let mut parts = 0;
        loop {
            answers.deleted(&mut wire, REQUESTOR.0, REQUESTOR.1, now);
            let (kind, part) = wire.take(REQUESTOR).expect("a part");
            assert_eq!(kind, ATOMS.text);
            if part.is_empty() {
                break;
            }
            got.extend_from_slice(&part);
            parts += 1;
            assert!(parts <= 64, "the answer has no end");
        }
        assert!(
            got == data,
            "the client got {} of {} bytes",
            got.len(),
            data.len()
        );
        assert!(parts >= 2, "{parts} parts");
        assert!(!wire.watched.contains(&REQUESTOR.0), "the watch ends");
        answers.deleted(&mut wire, REQUESTOR.0, REQUESTOR.1, now);
        assert_eq!(wire.take(REQUESTOR), None, "no part after the end");

        let small = owned(b"small".to_vec());
        answers.answer(&mut wire, &ATOMS, &request(ATOMS.text), Some(&small), now);
        assert_eq!(wire.take(REQUESTOR), Some((ATOMS.text, b"small".to_vec())));

        answers.answer(&mut wire, &ATOMS, &request(ATOMS.text), Some(&large), now);
        assert!(wire.take(REQUESTOR).is_some(), "the INCR property");
        answers.expire(&mut wire, now + ANSWER_WAIT);
        assert!(!wire.watched.contains(&REQUESTOR.0), "the late answer ends");
        answers.deleted(&mut wire, REQUESTOR.0, REQUESTOR.1, now + ANSWER_WAIT);
        assert_eq!(wire.take(REQUESTOR), None, "no part after the bound");
    }

    /// An image above the request limit goes in parts too. Every part
    /// has the type `image/png`, and the client gets every byte.
    ///
    /// Falsification: give no data for the image target in
    /// `Owned::data`. The owner then refuses the request, and the
    /// notification assertion goes RED.
    #[test]
    fn a_large_image_goes_in_parts() {
        let mut wire = FakeWire {
            max: XWAYLAND_MAX_REQUEST,
            ..FakeWire::default()
        };
        let data: Vec<u8> = (0..20u32 << 20).map(|n| (n % 241) as u8).collect();
        let image = Owned {
            payload: Payload {
                kind: ItemType::Image,
                data: data.clone(),
            },
            origin: "abcdefghijkl".to_string(),
        };
        let mut answers = Answers::default();
        let now = Instant::now();
        answers.answer(&mut wire, &ATOMS, &request(ATOMS.image), Some(&image), now);
        assert_eq!(wire.notified, [(request(ATOMS.image), REQUESTOR.1)]);
        let (kind, _) = wire.take(REQUESTOR).expect("the INCR property");
        assert_eq!(kind, ATOMS.incr);
        let mut got = Vec::new();
        for _ in 0..64 {
            answers.deleted(&mut wire, REQUESTOR.0, REQUESTOR.1, now);
            let (kind, part) = wire.take(REQUESTOR).expect("a part");
            assert_eq!(kind, ATOMS.image, "the type of each part");
            if part.is_empty() {
                break;
            }
            got.extend_from_slice(&part);
        }
        assert!(got == data, "the client got {} bytes", got.len());
    }

    /// A client that asks again on the property of an answer in parts
    /// ends that answer. The small answer goes out, and a later delete
    /// of the property sends no part of the old item.
    ///
    /// Falsification: keep the older answer in `Answers::answer`. The
    /// delete then writes a part of the old item, and the test goes RED.
    #[test]
    fn a_new_request_ends_the_older_answer() {
        let mut wire = FakeWire {
            max: XWAYLAND_MAX_REQUEST,
            ..FakeWire::default()
        };
        let large = owned(vec![7u8; 20 << 20]);
        let mut answers = Answers::default();
        let now = Instant::now();
        answers.answer(&mut wire, &ATOMS, &request(ATOMS.text), Some(&large), now);
        let (kind, _) = wire.take(REQUESTOR).expect("the INCR property");
        assert_eq!(kind, ATOMS.incr);
        answers.answer(&mut wire, &ATOMS, &request(ATOMS.origin), Some(&large), now);
        assert_eq!(
            wire.take(REQUESTOR),
            Some((ATOMS.origin, b"abcdefghijkl".to_vec()))
        );
        answers.deleted(&mut wire, REQUESTOR.0, REQUESTOR.1, now);
        assert_eq!(wire.take(REQUESTOR), None, "a part of the old item");
        assert!(!wire.watched.contains(&REQUESTOR.0), "the watch ends");
    }

    /// The owner lists its targets and serves the origin mark. A text
    /// item gives no image, and another selection gets no answer.
    #[test]
    fn the_owner_serves_its_targets() {
        let mut wire = FakeWire {
            max: XWAYLAND_MAX_REQUEST,
            ..FakeWire::default()
        };
        let item = owned(b"hello".to_vec());
        let mut answers = Answers::default();
        let now = Instant::now();
        answers.answer(&mut wire, &ATOMS, &request(ATOMS.targets), Some(&item), now);
        let (_, list) = wire.take(REQUESTOR).expect("the targets");
        let targets: Vec<u32> = list
            .as_chunks::<4>()
            .0
            .iter()
            .map(|four| u32::from_ne_bytes(*four))
            .collect();
        assert_eq!(
            targets,
            [ATOMS.targets, ATOMS.text, ATOMS.utf8_string, ATOMS.origin]
        );
        answers.answer(&mut wire, &ATOMS, &request(ATOMS.origin), Some(&item), now);
        assert_eq!(
            wire.take(REQUESTOR),
            Some((ATOMS.origin, b"abcdefghijkl".to_vec()))
        );
        answers.answer(&mut wire, &ATOMS, &request(ATOMS.image), Some(&item), now);
        assert_eq!(wire.take(REQUESTOR), None);
        let primary = Request {
            selection: 1,
            ..request(ATOMS.text)
        };
        answers.answer(&mut wire, &ATOMS, &primary, Some(&item), now);
        assert_eq!(wire.take(REQUESTOR), None);
        let refused: Vec<Atom> = wire.notified[2..]
            .iter()
            .map(|(_, property)| *property)
            .collect();
        assert_eq!(refused, [x11rb::NONE, x11rb::NONE]);
    }

    /// A `SelectionClear` of CLIPBOARD from the server marks the item as
    /// lost. The clear of another selection does not.
    ///
    /// Falsification: drop the `SelectionClear` arm of `note_selection`.
    /// The case goes RED.
    #[test]
    fn a_selection_clear_marks_the_item_lost() {
        const WINDOW: Window = 500;
        let clear = |selection: Atom| {
            Event::SelectionClear(xproto::SelectionClearEvent {
                response_type: xproto::SELECTION_CLEAR_EVENT,
                sequence: 0,
                time: 0,
                owner: WINDOW,
                selection,
            })
        };
        let mut pumped = Pumped::default();
        note_selection(&clear(1), &ATOMS, WINDOW, &mut pumped);
        assert!(!pumped.lost, "the clear of PRIMARY is not ours");
        note_selection(&clear(ATOMS.clipboard), &ATOMS, WINDOW, &mut pumped);
        assert!(pumped.lost, "another client took CLIPBOARD");
        assert_eq!(pumped.changes, 0, "a clear is no change of another owner");
    }

    /// An XFixes notify of CLIPBOARD with another owner counts one change.
    /// A notify of this window as the owner counts none: the provider
    /// wrote that item. A notify of another selection counts none.
    ///
    /// Falsification: drop the owner condition of the XFixes arm of
    /// `note_selection`. The own write then counts as a change, and the
    /// case goes RED. Drop the XFixes arm. No change counts, and the
    /// case goes RED.
    #[test]
    fn an_xfixes_notify_counts_the_change_of_another_owner() {
        use x11rb::protocol::xfixes;
        const WINDOW: Window = 500;
        const OTHER: Window = 600;
        let notify = |selection: Atom, owner: Window| {
            Event::XfixesSelectionNotify(xfixes::SelectionNotifyEvent {
                response_type: 0,
                subtype: xfixes::SelectionEvent::SET_SELECTION_OWNER,
                sequence: 0,
                window: WINDOW,
                owner,
                selection,
                timestamp: 0,
                selection_timestamp: 0,
            })
        };
        let mut pumped = Pumped::default();
        note_selection(
            &notify(ATOMS.clipboard, WINDOW),
            &ATOMS,
            WINDOW,
            &mut pumped,
        );
        assert_eq!(pumped.changes, 0, "the own write is no change");
        note_selection(&notify(1, OTHER), &ATOMS, WINDOW, &mut pumped);
        assert_eq!(pumped.changes, 0, "PRIMARY is never watched");
        note_selection(&notify(ATOMS.clipboard, OTHER), &ATOMS, WINDOW, &mut pumped);
        assert_eq!(pumped.changes, 1, "another owner changed CLIPBOARD");
        assert!(!pumped.lost, "a notify is no clear");
    }

    /// One authority entry in the file format.
    fn entry(family: u16, address: &[u8], number: &[u8], name: &[u8], data: &[u8]) -> Vec<u8> {
        let mut bytes = family.to_be_bytes().to_vec();
        for field in [address, number, name, data] {
            let length = u16::try_from(field.len()).expect("a short field");
            bytes.extend_from_slice(&length.to_be_bytes());
            bytes.extend_from_slice(field);
        }
        bytes
    }

    /// The cookie of the display comes from the matching entry.
    #[test]
    fn cookie_matches_family_address_and_display() {
        let dir = tempfile::tempdir().expect("a folder");
        let path = dir.path().join("auth");
        let mut file = entry(256, b"host", b"1", MIT_MAGIC_COOKIE, b"one");
        file.extend(entry(256, b"host", b"0", b"OTHER", b"two"));
        file.extend(entry(256, b"host", b"0", MIT_MAGIC_COOKIE, b"three"));
        std::fs::write(&path, file).expect("the file");
        let found = cookie(&path, Family::LOCAL, b"host", 0);
        assert_eq!(found, Some((MIT_MAGIC_COOKIE.to_vec(), b"three".to_vec())));
        assert_eq!(cookie(&path, Family::LOCAL, b"else", 0), None);
        assert_eq!(cookie(&path, Family::LOCAL, b"host", 7), None);
    }
}
