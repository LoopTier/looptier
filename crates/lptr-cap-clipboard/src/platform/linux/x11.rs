//! The X11 client of the Linux clipboard.
//!
//! The client reads and owns the CLIPBOARD selection. It also works
//! through XWayland. The PRIMARY selection is never read or written.
//!
//! [`Client`] holds the logic of a read and a write. It makes every
//! selection call through [`SelectionOps`], so a test can record the
//! selection of each call. [`Live`] implements the calls over `x11rb`.

use super::super::{
    IMAGE_MIME, KDE_HINT_MIME, ORIGIN_MIME, Payload, PlatformError, Snapshot, TEXT_MIME,
    detect_marks, origin_from_mark,
};
use crate::clip_msg::ItemType;
use std::time::{Duration, Instant};
use x11rb::connection::Connection as _;
use x11rb::protocol::Event;
use x11rb::protocol::xfixes::{ConnectionExt as _, SelectionEventMask};
use x11rb::protocol::xproto::{
    self, Atom, AtomEnum, ConnectionExt as _, CreateWindowAux, EventMask, PropMode, Property,
    SelectionNotifyEvent, SelectionRequestEvent, Window, WindowClass,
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

    /// Handle the events that wait now.
    pub fn pump(&mut self) -> Pumped {
        let pumped = self.ops.pump(self.owned.as_ref());
        if pumped.lost {
            self.owned = None;
        }
        pumped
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
}

/// Map an `x11rb` error to a platform error with no clipboard content.
fn failed(error: impl std::fmt::Display) -> PlatformError {
    PlatformError::Failed(format!("x11: {error}"))
}

impl Live {
    /// Connect to one X11 display with its authority file.
    ///
    /// The client reads the authority file itself, so the environment of
    /// the Service needs no display variable.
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

    /// Answer one request of another client from the owned item.
    fn answer(&self, request: &SelectionRequestEvent, owned: Option<&Owned>) {
        let property = if request.property == x11rb::NONE {
            request.target
        } else {
            request.property
        };
        let atoms = &self.atoms;
        let served = match owned {
            Some(item) if request.selection == atoms.clipboard => {
                if request.target == atoms.targets {
                    self.conn
                        .change_property32(
                            PropMode::REPLACE,
                            request.requestor,
                            property,
                            AtomEnum::ATOM,
                            &item.targets(atoms),
                        )
                        .is_ok()
                } else if let Some(data) = item.data(atoms, request.target) {
                    self.conn
                        .change_property8(
                            PropMode::REPLACE,
                            request.requestor,
                            property,
                            request.target,
                            data,
                        )
                        .is_ok()
                } else {
                    false
                }
            }
            _ => false,
        };
        let notify = SelectionNotifyEvent {
            response_type: xproto::SELECTION_NOTIFY_EVENT,
            sequence: 0,
            time: request.time,
            requestor: request.requestor,
            selection: request.selection,
            target: request.target,
            property: if served { property } else { x11rb::NONE },
        };
        let _ = self
            .conn
            .send_event(false, request.requestor, EventMask::NO_EVENT, notify);
    }

    /// Handle one event of a pass.
    fn handle(&self, event: &Event, owned: Option<&Owned>, pumped: &mut Pumped) {
        match event {
            Event::SelectionRequest(request) => self.answer(request, owned),
            Event::SelectionClear(clear) if clear.selection == self.atoms.clipboard => {
                pumped.lost = true;
            }
            Event::XfixesSelectionNotify(notify)
                if notify.selection == self.atoms.clipboard && notify.owner != self.window =>
            {
                pumped.changes += 1;
            }
            _ => {}
        }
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
        while let Ok(Some(event)) = self.conn.poll_for_event() {
            self.handle(&event, owned, &mut pumped);
        }
        let _ = self.conn.flush();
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
