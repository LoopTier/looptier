//! The platform clipboards behind one small trait.
//!
//! The stream task reads and writes the clipboard through [`Platform`].
//! Each operating system has one module. The tests use a fake behind the
//! same trait, so they need no display.
//!
//! The module also holds the item model, the origin mark, and the
//! detection of the concealed and transient marks.

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "linux")]
use linux::LinuxPlatform as SystemPlatform;

#[cfg(target_os = "macos")]
use macos::MacPlatform as SystemPlatform;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
use NoClipboard as SystemPlatform;

#[cfg(any(test, feature = "test-util"))]
pub mod fake;

use crate::clip_msg::ItemType;
use std::time::Duration;

/// The pasteboard type of the origin mark on macOS.
pub const ORIGIN_TYPE_MACOS: &str = "com.looptier.origin";

/// The MIME type of the origin mark on Linux.
pub const ORIGIN_MIME: &str = "application/vnd.looptier.origin";

/// The pasteboard type that marks a concealed item on macOS.
pub const CONCEALED_TYPE_MACOS: &str = "org.nspasteboard.ConcealedType";

/// The pasteboard type that marks a transient item on macOS.
pub const TRANSIENT_TYPE_MACOS: &str = "org.nspasteboard.TransientType";

/// The MIME type of the password manager hint on Linux.
pub const KDE_HINT_MIME: &str = "x-kde-passwordManagerHint";

/// The value of [`KDE_HINT_MIME`] that marks a concealed item.
pub const KDE_HINT_SECRET: &[u8] = b"secret";

/// The pasteboard type of text on macOS.
pub const TEXT_TYPE_MACOS: &str = "public.utf8-plain-text";

/// The pasteboard type of an image on macOS.
pub const IMAGE_TYPE_MACOS: &str = "public.png";

/// The MIME type of text on Linux.
pub const TEXT_MIME: &str = "text/plain;charset=utf-8";

/// The MIME type of an image on Linux.
pub const IMAGE_MIME: &str = "image/png";

/// The first eight bytes of every PNG file.
pub const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// The number of tries of a platform call that the system refuses.
pub const BUSY_TRIES: u32 = 3;

/// The pause between two tries of a refused platform call.
pub const BUSY_PAUSE: Duration = Duration::from_millis(33);

/// The longest origin mark that a read accepts, in bytes.
///
/// Any program can write the mark type. A longer value is no mark of
/// LoopTier, and the item then counts as an item of the Target.
pub const MAX_ORIGIN_MARK_LEN: usize = 64;

/// The longest wait of the platform actor between two event passes.
///
/// A platform that owns a selection or holds a connection gets a pass at
/// least this often.
pub const PUMP_TICK: Duration = Duration::from_millis(20);

/// One read of the clipboard.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// The selection generation of the platform.
    ///
    /// The value rises at each selection change that the platform
    /// reports, also when the new item has the same content. The actor
    /// counts the difference of two values as the number of changes
    /// between them. A platform therefore counts from zero: the first
    /// value after a new selection source is one, on every platform.
    pub generation: u64,
    /// The text of the item, as the platform gave it.
    pub text: Option<Vec<u8>>,
    /// The PNG data of the item.
    pub image: Option<Vec<u8>>,
    /// The value of the origin mark: the short ID of a Controller.
    pub origin: Option<String>,
    /// A password manager marked the item as concealed.
    pub concealed: bool,
    /// A program marked the item as transient.
    pub transient: bool,
}

impl Snapshot {
    /// Return true when the item holds neither text nor an image.
    pub fn is_empty(&self) -> bool {
        self.text.is_none() && self.image.is_none()
    }

    /// The data of one type, when the item holds it.
    pub fn data(&self, kind: ItemType) -> Option<&[u8]> {
        match kind {
            ItemType::Text => self.text.as_deref(),
            ItemType::Image => self.image.as_deref(),
        }
    }
}

/// One item that a Controller writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payload {
    /// The type of the item.
    pub kind: ItemType,
    /// The data: UTF-8 text or a PNG.
    pub data: Vec<u8>,
}

/// Why a platform call failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlatformError {
    /// No display session was found.
    #[error("no display session")]
    NoDisplay,
    /// The display offers no data-control protocol, and X11 failed too.
    #[error("the display offers no data-control protocol")]
    NoDataControl,
    /// The system refused the pasteboard read.
    #[error("the system refused the pasteboard")]
    Denied,
    /// The platform refused the clipboard for the moment.
    #[error("the clipboard is busy")]
    Busy,
    /// The platform call failed for another reason.
    #[error("the clipboard call failed: {0}")]
    Failed(String),
}

impl PlatformError {
    /// The error code of the wire and of the IPC surface.
    ///
    /// A failure without a code of its own gives `clipboard_busy`, so
    /// the person tries again.
    pub fn code(&self) -> &'static str {
        match self {
            PlatformError::NoDisplay => lptr_ipc::ERR_NO_DISPLAY,
            PlatformError::NoDataControl => lptr_ipc::ERR_NO_DATA_CONTROL,
            PlatformError::Denied => lptr_ipc::ERR_PASTEBOARD_DENIED,
            PlatformError::Busy | PlatformError::Failed(_) => lptr_ipc::ERR_CLIPBOARD_BUSY,
        }
    }
}

/// The clipboard of one operating system.
///
/// One actor thread of the Service owns the platform and makes every
/// call. Between two requests the actor gives the platform event passes
/// through [`Platform::pump`]. A platform that owns the selection serves
/// the paste requests of other programs there.
pub trait Platform: Send {
    /// Read the current item.
    fn read(&mut self) -> Result<Snapshot, PlatformError>;

    /// Install one item with the origin mark in one clipboard change.
    ///
    /// `origin` is the short ID of the Controller. The call writes no
    /// concealed or transient mark. It returns after the platform
    /// accepted the new selection, with the generation of that
    /// selection. The platform keeps the item and serves it later.
    fn write(&mut self, item: &Payload, origin: &str) -> Result<u64, PlatformError>;

    /// Handle the platform events that wait now, without a long block.
    ///
    /// The owner of a selection answers paste requests here. The call
    /// also notes a selection change and the loss of the selection.
    fn pump(&mut self) {}

    /// The selection generation now.
    ///
    /// The value rises at each selection change that the platform
    /// observed, in an event pass or in a call. The actor reads it after
    /// each pass and tells every watch of a change. The actor counts the
    /// difference of two values as the number of changes. The value
    /// therefore counts from zero (see [`Snapshot::generation`]).
    fn generation(&self) -> u64 {
        0
    }

    /// Return true while the platform needs event passes.
    ///
    /// The actor then wakes at least every [`PUMP_TICK`]. Else it
    /// sleeps until the next request.
    fn needs_pump(&self) -> bool {
        false
    }

    /// Give up the selection and close every connection.
    ///
    /// The actor calls it once, at the stop of the Service.
    fn stop(&mut self) {}
}

/// The concealed and transient marks of one item.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Marks {
    /// A password manager marked the item as concealed.
    pub concealed: bool,
    /// A program marked the item as transient.
    pub transient: bool,
}

/// Read the marks of an item from its type list.
///
/// The macOS types mark an item by their presence. The KDE hint marks
/// it only with the value `secret`, so `hint_value` reads that value.
pub fn detect_marks<'a>(
    types: impl IntoIterator<Item = &'a str>,
    hint_value: impl FnOnce() -> Option<Vec<u8>>,
) -> Marks {
    let mut marks = Marks::default();
    let mut hint = false;
    for kind in types {
        match kind {
            CONCEALED_TYPE_MACOS => marks.concealed = true,
            TRANSIENT_TYPE_MACOS => marks.transient = true,
            KDE_HINT_MIME => hint = true,
            _ => {}
        }
    }
    if hint && hint_value().is_some_and(|value| value.trim_ascii() == KDE_HINT_SECRET) {
        marks.concealed = true;
    }
    marks
}

/// Read the value of an origin mark.
///
/// Any program can write the mark type. Only a short Device ID counts:
/// lowercase base32 within [`MAX_ORIGIN_MARK_LEN`] bytes. Every other
/// value gives nothing, and the item counts as an item of the Target.
pub fn origin_from_mark(value: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(value).ok()?.trim_ascii();
    let valid = text.len() <= MAX_ORIGIN_MARK_LEN && crate::clip_msg::is_id_text(text);
    valid.then(|| text.to_string())
}

/// Run one platform call, and try again while the platform is busy.
///
/// The call makes at most [`BUSY_TRIES`] tries with [`BUSY_PAUSE`]
/// between two of them. The last refusal gives [`PlatformError::Busy`].
pub fn retry_busy<T>(
    mut call: impl FnMut() -> Result<T, PlatformError>,
) -> Result<T, PlatformError> {
    let mut tries = 1;
    loop {
        match call() {
            Err(PlatformError::Busy) if tries < BUSY_TRIES => {
                tries += 1;
                std::thread::sleep(BUSY_PAUSE);
            }
            other => return other,
        }
    }
}

/// The platform of a system that this build serves with no clipboard.
///
/// Every call gives [`PlatformError::NoDisplay`].
#[derive(Debug, Default)]
pub struct NoClipboard;

impl Platform for NoClipboard {
    fn read(&mut self) -> Result<Snapshot, PlatformError> {
        Err(PlatformError::NoDisplay)
    }

    fn write(&mut self, _item: &Payload, _origin: &str) -> Result<u64, PlatformError> {
        Err(PlatformError::NoDisplay)
    }
}

/// The clipboard of this system.
///
/// A system without a platform module gets [`NoClipboard`]: the Service
/// then reports that it finds no display session.
pub fn system() -> Box<dyn Platform> {
    // `SystemPlatform` is a struct on Linux and macOS and a unit struct
    // elsewhere; the boxed form reads clean on all.
    Box::<SystemPlatform>::default()
}

/// Two refusals then a pass succeed; four refusals give `Busy`. The
/// Service retries its platform reads and writes in the same way.
///
/// Falsification: set `BUSY_TRIES` to 2, and the helper cases go RED.
/// Call the platform without `retry_busy` in the actor, and the Service
/// cases go RED.
#[cfg(test)]
#[test]
fn busy_retries() {
    use std::cell::Cell;
    use std::sync::Arc;
    use std::time::Instant;

    let calls = Cell::new(0);
    let start = Instant::now();
    let read = retry_busy(|| {
        calls.set(calls.get() + 1);
        if calls.get() < 3 {
            Err(PlatformError::Busy)
        } else {
            Ok(7)
        }
    });
    assert_eq!(read, Ok(7));
    assert_eq!(calls.get(), 3);
    assert!(start.elapsed() >= BUSY_PAUSE * 2, "two pauses of 33 ms");
    assert_eq!(BUSY_PAUSE, Duration::from_millis(33));

    let calls = Cell::new(0);
    let refused: Result<(), _> = retry_busy(|| {
        calls.set(calls.get() + 1);
        Err(PlatformError::Busy)
    });
    assert_eq!(refused, Err(PlatformError::Busy));
    assert_eq!(calls.get(), 3);
    assert_eq!(PlatformError::Busy.code(), "clipboard_busy");

    // The Service: the same tries through its actor.
    let fake = Arc::new(fake::MemoryPlatform::new());
    fake.put(Snapshot {
        text: Some(b"x".to_vec()),
        ..Snapshot::default()
    });
    let service = crate::ClipboardService::new(Box::new(Arc::clone(&fake)), Arc::new(|_| None))
        .expect("a service");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    fake.busy_times(2);
    let start = Instant::now();
    let read = runtime.block_on(service.read()).map(|counted| counted.seq);
    assert_eq!(read, Ok(1));
    assert_eq!(fake.read_calls(), 3);
    assert!(start.elapsed() >= BUSY_PAUSE * 2, "two pauses of 33 ms");
    fake.busy_times(4);
    let read = runtime.block_on(service.read()).map(|counted| counted.seq);
    assert_eq!(read, Err("clipboard_busy"));
    assert_eq!(fake.read_calls(), 6);
    let item = Payload {
        kind: ItemType::Text,
        data: b"y".to_vec(),
    };
    fake.busy_times(2);
    let start = Instant::now();
    let written = runtime.block_on(service.write(item.clone(), "abcdefghijkl"));
    assert_eq!(written, Ok(2));
    assert_eq!(fake.write_calls(), 3);
    assert!(start.elapsed() >= BUSY_PAUSE * 2, "two pauses of 33 ms");
    fake.busy_times(4);
    let written = runtime.block_on(service.write(item, "abcdefghijkl"));
    assert_eq!(written, Err("clipboard_busy"));
    assert_eq!(fake.write_calls(), 6);
}

/// The actor tells a listening watch of each change of the platform
/// within 250 ms, with no request between. The fake platform stands for
/// the change event of each path. The Linux paths raise the generation
/// at the data-control `selection` event and at the XFixes event. Their
/// own tests check that.
///
/// Falsification: give a watch no event pass in `run_actor`. The actor
/// then sleeps until the next request, and the case goes RED.
#[cfg(test)]
#[test]
fn listeners() {
    use std::sync::Arc;
    use std::time::Instant;

    let fake = Arc::new(fake::MemoryPlatform::new());
    let service = crate::ClipboardService::new(Box::new(Arc::clone(&fake)), Arc::new(|_| None))
        .expect("a service");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime");
    let mut changes = service.changes.subscribe();
    // A first request wakes the actor, which then sees the watch.
    let _ = runtime.block_on(service.read());
    for n in 0..3u8 {
        changes.borrow_and_update();
        let start = Instant::now();
        fake.put(Snapshot {
            text: Some(vec![b'a' + n]),
            ..Snapshot::default()
        });
        let changed = runtime.block_on(async {
            tokio::time::timeout(Duration::from_millis(250), changes.changed()).await
        });
        assert!(
            matches!(changed, Ok(Ok(()))),
            "change {n} after {:?}",
            start.elapsed()
        );
        assert_eq!(*changes.borrow(), fake.generation());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// The macOS types mark by presence, the KDE hint by its value.
    ///
    /// Falsification: drop the value check of the hint in
    /// `detect_marks`. The `other` hint assertion goes RED.
    #[test]
    fn marks_come_from_the_type_list() {
        let none = detect_marks([TEXT_TYPE_MACOS], || None);
        assert_eq!(none, Marks::default());
        let mac = detect_marks(
            [TEXT_TYPE_MACOS, CONCEALED_TYPE_MACOS, TRANSIENT_TYPE_MACOS],
            || None,
        );
        assert!(mac.concealed && mac.transient);
        let secret = detect_marks([TEXT_MIME, KDE_HINT_MIME], || Some(b"secret\n".to_vec()));
        assert!(secret.concealed && !secret.transient);
        let other = detect_marks([TEXT_MIME, KDE_HINT_MIME], || Some(b"other".to_vec()));
        assert!(!other.concealed);
        // The value is read only when the hint type is present.
        let read = Cell::new(false);
        detect_marks([TEXT_MIME], || {
            read.set(true);
            None
        });
        assert!(!read.get(), "no hint type, no read of a value");
    }

    /// The two origin mark types hold their fixed names.
    #[test]
    fn origin_mark_names_are_fixed() {
        assert_eq!(ORIGIN_TYPE_MACOS, "com.looptier.origin");
        assert_eq!(ORIGIN_MIME, "application/vnd.looptier.origin");
    }

    /// Only a short Device ID counts as an origin mark.
    ///
    /// Falsification: return the text without the check in
    /// `origin_from_mark`. The escape assertion goes RED.
    #[test]
    fn origin_mark_takes_a_short_id_only() {
        assert_eq!(
            origin_from_mark(b"abcdefghij23\n").as_deref(),
            Some("abcdefghij23")
        );
        assert_eq!(origin_from_mark(b"\x1b[31mred"), None);
        assert_eq!(origin_from_mark(b"ABCDEF"), None);
        assert_eq!(origin_from_mark(&[b'a'; MAX_ORIGIN_MARK_LEN + 1]), None);
        assert_eq!(origin_from_mark(&[0xff, 0xfe]), None);
    }

    /// Each platform error carries its own code.
    #[test]
    fn errors_carry_their_codes() {
        assert_eq!(PlatformError::NoDisplay.code(), "no_display");
        assert_eq!(PlatformError::NoDataControl.code(), "no_data_control");
        assert_eq!(PlatformError::Denied.code(), "pasteboard_denied");
    }
}
