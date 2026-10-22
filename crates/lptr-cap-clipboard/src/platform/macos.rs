//! The macOS clipboard.
//!
//! The Service reads and writes the general pasteboard from its own
//! process, as the Aqua LaunchAgent of the user. Every call runs on the
//! actor thread of the Service. The platform holds no pasteboard
//! object: each call takes the general pasteboard of the moment, inside
//! its own autorelease pool, and keeps owned Rust values only.
//!
//! A watch learns of a change from a poll of `changeCount` every
//! [`CHANGE_COUNT_POLL`]. The actor gives the platform an event pass at
//! least that often while a watch listens.
//!
//! The pasteboard calls sit behind [`Pasteboard`]. The tests then use a
//! fake pasteboard and need no logged-in session.

use super::{
    IMAGE_TYPE_MACOS, ORIGIN_TYPE_MACOS, Payload, Platform, PlatformError, Snapshot,
    TEXT_TYPE_MACOS, detect_marks, origin_from_mark,
};
use crate::clip_msg::ItemType;
use objc2::exception::catch;
use objc2::rc::autoreleasepool;
use objc2::runtime::NSObjectProtocol;
use objc2::sel;
use objc2_app_kit::{NSPasteboard, NSPasteboardAccessBehavior, NSPasteboardContentsOptions};
use objc2_foundation::{NSData, NSString};
use std::panic::UnwindSafe;
use std::time::{Duration, Instant};

/// The pause between two reads of `changeCount` while a watch listens.
pub const CHANGE_COUNT_POLL: Duration = Duration::from_millis(250);

/// The calls of the general pasteboard that the platform makes.
///
/// [`GeneralPasteboard`] makes them on the real pasteboard. The tests
/// make them on a fake. Every call can fail: the pasteboard server can
/// refuse the call of the moment, and the error names the reason.
pub trait Pasteboard: Send {
    /// The change count of the pasteboard.
    ///
    /// The count rises at each new content of any program.
    fn change_count(&self) -> Result<isize, PlatformError>;

    /// Return true when the system denies every read of this process.
    fn denies_access(&self) -> Result<bool, PlatformError>;

    /// The types of every item on the pasteboard.
    ///
    /// `None` when the pasteboard gave no type list.
    fn types(&self) -> Result<Option<Vec<String>>, PlatformError>;

    /// The data of one type, from the first item that holds it.
    fn data_for_type(&self, kind: &str) -> Result<Option<Vec<u8>>, PlatformError>;

    /// Start a new content: one pasteboard change, with no option.
    ///
    /// The call returns the new change count.
    fn prepare_for_new_contents(&self) -> Result<isize, PlatformError>;

    /// Set the data of one type on the new content.
    ///
    /// Return false when the pasteboard refused the data.
    fn set_data(&self, data: &[u8], kind: &str) -> Result<bool, PlatformError>;
}

/// The general pasteboard of the login session of this process.
#[derive(Debug, Default)]
pub struct GeneralPasteboard;

impl GeneralPasteboard {
    /// Run one Cocoa sequence in its own autorelease pool, and catch
    /// its Objective-C exception.
    ///
    /// The actor thread of the Service is a secondary thread and has no
    /// pool of its own. The pool ends with the sequence, so the sequence
    /// returns owned Rust values or scalars only. No autoreleased object
    /// crosses the pool.
    ///
    /// An Objective-C exception ends the sequence as
    /// [`PlatformError::Busy`], the code `clipboard_busy`. AppKit raises
    /// one for a communication error with the pasteboard server, in
    /// `dataForType`, `types`, `setData_forType`, and the other calls.
    /// The busy rule fits: the person tries again. The Service goes on.
    fn guarded<T>(sequence: impl FnOnce() -> T + UnwindSafe) -> Result<T, PlatformError> {
        autoreleasepool(|_| {
            catch(sequence).map_err(|exception| {
                let reason = exception
                    .as_deref()
                    .map_or_else(|| "nil".to_string(), ToString::to_string);
                lptr_log::emit!(
                    lptr_log::catalog::CLIPBOARD_PASTEBOARD_EXCEPTION,
                    reason = reason
                );
                PlatformError::Busy
            })
        })
    }

    /// Run one call sequence on the general pasteboard of the moment,
    /// under [`Self::guarded`].
    fn call<T>(sequence: impl FnOnce(&NSPasteboard) -> T + UnwindSafe) -> Result<T, PlatformError> {
        Self::guarded(|| sequence(&NSPasteboard::generalPasteboard()))
    }
}

impl Pasteboard for GeneralPasteboard {
    fn change_count(&self) -> Result<isize, PlatformError> {
        Self::call(|board| board.changeCount())
    }

    fn denies_access(&self) -> Result<bool, PlatformError> {
        Self::call(|board| {
            // `accessBehavior` exists from macOS 15.4. An older system
            // has no such selector and denies no read.
            board.respondsToSelector(sel!(accessBehavior))
                && board.accessBehavior() == NSPasteboardAccessBehavior::AlwaysDeny
        })
    }

    fn types(&self) -> Result<Option<Vec<String>>, PlatformError> {
        Self::call(|board| {
            let mut types: Vec<String> =
                board.types()?.iter().map(|kind| kind.to_string()).collect();
            // The marks of a password manager can sit on any item.
            if let Some(items) = board.pasteboardItems() {
                for item in items.iter() {
                    for kind in item.types().iter() {
                        let kind = kind.to_string();
                        if !types.contains(&kind) {
                            types.push(kind);
                        }
                    }
                }
            }
            Some(types)
        })
    }

    fn data_for_type(&self, kind: &str) -> Result<Option<Vec<u8>>, PlatformError> {
        Self::call(|board| {
            board
                .dataForType(&NSString::from_str(kind))
                .map(|data| data.to_vec())
        })
    }

    fn prepare_for_new_contents(&self) -> Result<isize, PlatformError> {
        Self::call(|board| {
            // No option: the item behaves as a local copy.
            board.prepareForNewContentsWithOptions(NSPasteboardContentsOptions::empty())
        })
    }

    fn set_data(&self, data: &[u8], kind: &str) -> Result<bool, PlatformError> {
        Self::call(|board| {
            board.setData_forType(Some(&NSData::with_bytes(data)), &NSString::from_str(kind))
        })
    }
}

/// The clipboard of a macOS host.
///
/// The selection generation rises by the change count of the pasteboard
/// since the last observed count. A poll, a read, and a write each
/// observe the count. The first observation is one change: the
/// pasteboard is a new selection source, as a new display client is on
/// Linux. The first generation is therefore one on every platform.
pub struct MacPlatform {
    /// The pasteboard calls.
    board: Box<dyn Pasteboard>,
    /// The change count of the last observation, when one happened.
    count: Option<isize>,
    /// The time of the last poll.
    polled: Option<Instant>,
    /// The selection generation. It rises at each observed change.
    generation: u64,
}

impl std::fmt::Debug for MacPlatform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacPlatform")
            .field("count", &self.count)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl MacPlatform {
    /// The general pasteboard of this host.
    pub fn new() -> Self {
        Self::with(Box::new(GeneralPasteboard))
    }

    /// A platform over the given pasteboard calls.
    pub fn with(board: Box<dyn Pasteboard>) -> Self {
        Self {
            board,
            count: None,
            polled: None,
            generation: 0,
        }
    }

    /// Note the change count now, and count the changes since the last
    /// note.
    ///
    /// The first note is one change: the new selection source. A count
    /// that went down is one change: the pasteboard server started
    /// again.
    fn note(&mut self, count: isize) {
        let changes = match self.count {
            Some(last) if count >= last => u64::try_from(count - last).unwrap_or(1),
            Some(_) | None => 1,
        };
        self.count = Some(count);
        self.generation = self.generation.saturating_add(changes);
    }

    /// Read the change count now and note it.
    ///
    /// A failed read leaves the count as it was. The next poll comes
    /// after the interval.
    fn poll(&mut self) -> Result<(), PlatformError> {
        self.polled = Some(Instant::now());
        let count = self.board.change_count()?;
        self.note(count);
        Ok(())
    }

    /// The data of one type, when the type list holds it.
    ///
    /// A listed type with no data is a refusal of the moment. The
    /// content changed between the two calls, or the system gave none.
    fn data_of(&self, types: &[String], kind: &str) -> Result<Option<Vec<u8>>, PlatformError> {
        if !types.iter().any(|listed| listed == kind) {
            return Ok(None);
        }
        self.board
            .data_for_type(kind)?
            .map(Some)
            .ok_or(PlatformError::Busy)
    }
}

impl Default for MacPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl Platform for MacPlatform {
    fn read(&mut self) -> Result<Snapshot, PlatformError> {
        if self.board.denies_access()? {
            return Err(PlatformError::Denied);
        }
        self.poll()?;
        let types = self.board.types()?.ok_or(PlatformError::Busy)?;
        let marks = detect_marks(types.iter().map(String::as_str), || None);
        let text = self.data_of(&types, TEXT_TYPE_MACOS)?;
        let image = self.data_of(&types, IMAGE_TYPE_MACOS)?;
        let origin = self
            .data_of(&types, ORIGIN_TYPE_MACOS)?
            .and_then(|mark| origin_from_mark(&mark));
        Ok(Snapshot {
            generation: self.generation,
            text,
            image,
            origin,
            concealed: marks.concealed,
            transient: marks.transient,
        })
    }

    fn write(&mut self, item: &Payload, origin: &str) -> Result<u64, PlatformError> {
        let kind = match item.kind {
            ItemType::Text => TEXT_TYPE_MACOS,
            ItemType::Image => IMAGE_TYPE_MACOS,
        };
        // One pasteboard change: the new content, then the item and the
        // origin mark on it.
        let count = self.board.prepare_for_new_contents()?;
        self.polled = Some(Instant::now());
        if self.count.is_none() {
            // The first observation is a write: the source first, then
            // its one change.
            self.note(count.saturating_sub(1));
        }
        self.note(count);
        if !self.board.set_data(&item.data, kind)? {
            return Err(PlatformError::Failed(
                "the pasteboard refused the item".to_string(),
            ));
        }
        if !self.board.set_data(origin.as_bytes(), ORIGIN_TYPE_MACOS)? {
            return Err(PlatformError::Failed(
                "the pasteboard refused the origin mark".to_string(),
            ));
        }
        Ok(self.generation)
    }

    fn pump(&mut self) {
        let due = self
            .polled
            .is_none_or(|at| at.elapsed() >= CHANGE_COUNT_POLL);
        if due && let Err(error) = self.poll() {
            tracing::debug!(%error, "the change count poll failed");
        }
    }

    fn generation(&self) -> u64 {
        self.generation
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{CONCEALED_TYPE_MACOS, PUMP_TICK, TRANSIENT_TYPE_MACOS, retry_busy};
    use std::sync::{Arc, Mutex};

    /// The state of the fake pasteboard, shared with the test.
    #[derive(Debug, Default)]
    struct State {
        /// The change count.
        count: isize,
        /// The reads of the change count.
        count_reads: u64,
        /// The data of each type of the current content.
        data: Vec<(String, Vec<u8>)>,
        /// True when the system denies every read.
        denied: bool,
        /// True when the pasteboard gives no type list.
        no_types: bool,
        /// True when every call fails: the pasteboard server refuses
        /// the process for the moment.
        broken: bool,
        /// The calls of `prepare_for_new_contents`.
        prepares: u64,
    }

    /// A pasteboard in memory.
    #[derive(Debug, Default)]
    struct FakePasteboard(Arc<Mutex<State>>);

    impl FakePasteboard {
        fn new() -> (Self, Arc<Mutex<State>>) {
            let state = Arc::new(Mutex::new(State::default()));
            (Self(Arc::clone(&state)), state)
        }

        fn state(&self) -> std::sync::MutexGuard<'_, State> {
            self.0.lock().expect("the fake state")
        }

        /// The state for one call, or the refusal of a broken pasteboard.
        fn call(&self) -> Result<std::sync::MutexGuard<'_, State>, PlatformError> {
            let state = self.state();
            if state.broken {
                return Err(PlatformError::Busy);
            }
            Ok(state)
        }
    }

    /// Replace the content, as another program does: one change.
    fn put(state: &Mutex<State>, data: &[(&str, &[u8])]) {
        let mut state = state.lock().expect("the fake state");
        state.count += 1;
        state.data = data
            .iter()
            .map(|(kind, bytes)| (kind.to_string(), bytes.to_vec()))
            .collect();
    }

    impl Pasteboard for FakePasteboard {
        fn change_count(&self) -> Result<isize, PlatformError> {
            let mut state = self.call()?;
            state.count_reads += 1;
            Ok(state.count)
        }

        fn denies_access(&self) -> Result<bool, PlatformError> {
            Ok(self.call()?.denied)
        }

        fn types(&self) -> Result<Option<Vec<String>>, PlatformError> {
            let state = self.call()?;
            if state.no_types {
                return Ok(None);
            }
            Ok(Some(
                state.data.iter().map(|(kind, _)| kind.clone()).collect(),
            ))
        }

        fn data_for_type(&self, kind: &str) -> Result<Option<Vec<u8>>, PlatformError> {
            Ok(self
                .call()?
                .data
                .iter()
                .find(|(listed, _)| listed == kind)
                .map(|(_, bytes)| bytes.clone()))
        }

        fn prepare_for_new_contents(&self) -> Result<isize, PlatformError> {
            let mut state = self.call()?;
            state.prepares += 1;
            state.count += 1;
            state.data.clear();
            Ok(state.count)
        }

        fn set_data(&self, data: &[u8], kind: &str) -> Result<bool, PlatformError> {
            self.call()?.data.push((kind.to_string(), data.to_vec()));
            Ok(true)
        }
    }

    fn count_reads(state: &Mutex<State>) -> u64 {
        state.lock().expect("the fake state").count_reads
    }

    /// The platform reads `changeCount` every 250 ms, not more often. A
    /// change of another program raises one generation within 250 ms of
    /// the change. The Service tells a watch within the same time plus
    /// three event ticks.
    ///
    /// Falsification: make `pump` poll on every pass, and the interval
    /// assertion goes RED. Make `pump` never poll, and the change is
    /// never seen.
    #[test]
    fn change_count_poll() {
        assert_eq!(CHANGE_COUNT_POLL, Duration::from_millis(250));
        let (fake, state) = FakePasteboard::new();
        put(&state, &[(TEXT_TYPE_MACOS, b"one")]);
        let mut platform = MacPlatform::with(Box::new(fake));
        let start = Instant::now();
        platform.pump();
        assert_eq!(count_reads(&state), 1, "the first pass polls");
        assert_eq!(
            platform.generation(),
            1,
            "the first poll is the new source: one generation, as on Linux"
        );
        // The passes inside the interval read no count.
        while start.elapsed() < CHANGE_COUNT_POLL / 2 {
            platform.pump();
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(count_reads(&state), 1, "no read inside the interval");
        // The next poll comes at the interval. A change right after it
        // is the worst case: the poll after that sees it.
        while count_reads(&state) < 2 {
            platform.pump();
            std::thread::sleep(Duration::from_millis(1));
        }
        let interval = start.elapsed();
        assert!(
            interval >= CHANGE_COUNT_POLL
                && interval < CHANGE_COUNT_POLL + Duration::from_millis(50),
            "the second poll after {interval:?}"
        );
        put(&state, &[(TEXT_TYPE_MACOS, b"two")]);
        let changed = Instant::now();
        while platform.generation() == 1 {
            assert!(
                changed.elapsed() < Duration::from_secs(2),
                "the change is never seen"
            );
            platform.pump();
            std::thread::sleep(Duration::from_millis(1));
        }
        let seen = changed.elapsed();
        assert!(
            seen <= CHANGE_COUNT_POLL + Duration::from_millis(20),
            "the change seen after {seen:?}"
        );
        assert_eq!(platform.generation(), 2, "one change, one generation");
        assert_eq!(count_reads(&state), 3, "one poll per interval");

        // The Service: the actor polls through its event passes. A watch
        // learns of the change within the interval plus three ticks.
        let (fake, state) = FakePasteboard::new();
        put(&state, &[(TEXT_TYPE_MACOS, b"one")]);
        let service = crate::ClipboardService::new(
            Box::new(MacPlatform::with(Box::new(fake))),
            Arc::new(|_| None),
        )
        .expect("a service");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("a runtime");
        let mut changes = service.changes.subscribe();
        let read = runtime.block_on(service.read()).expect("a read");
        assert_eq!(read.snapshot.text.as_deref(), Some(&b"one"[..]));
        assert_eq!(
            read.seq, 1,
            "the first read is the first sequence, as on Linux"
        );
        changes.borrow_and_update();
        put(&state, &[(TEXT_TYPE_MACOS, b"two")]);
        let changed = Instant::now();
        let told = runtime.block_on(async {
            tokio::time::timeout(CHANGE_COUNT_POLL + PUMP_TICK * 3, changes.changed()).await
        });
        assert!(
            matches!(told, Ok(Ok(()))),
            "the watch told after {:?}",
            changed.elapsed()
        );
        assert_eq!(*changes.borrow(), 2);
    }

    /// A write is one pasteboard change: one `prepareForNewContents`
    /// with the item and the origin mark set on it. The change count
    /// rises by one, and so does the generation. A read of the written
    /// content gives the origin and no other mark.
    ///
    /// Falsification: call `prepare_for_new_contents` once per type in
    /// `write`, and the prepare assertion goes RED.
    #[test]
    fn a_write_is_one_pasteboard_change() {
        let (fake, state) = FakePasteboard::new();
        put(
            &state,
            &[(TEXT_TYPE_MACOS, b"old"), (CONCEALED_TYPE_MACOS, b"")],
        );
        let mut platform = MacPlatform::with(Box::new(fake));
        let before = platform.read().expect("a read");
        assert!(before.concealed);
        let count = state.lock().expect("the fake state").count;
        let item = Payload {
            kind: ItemType::Text,
            data: b"hello".to_vec(),
        };
        let generation = platform.write(&item, "abcdefghijkl").expect("a write");
        {
            let state = state.lock().expect("the fake state");
            assert_eq!(state.prepares, 1, "one new content");
            assert_eq!(state.count, count + 1, "one pasteboard change");
            assert_eq!(
                state.data,
                vec![
                    (TEXT_TYPE_MACOS.to_string(), b"hello".to_vec()),
                    (ORIGIN_TYPE_MACOS.to_string(), b"abcdefghijkl".to_vec()),
                ]
            );
        }
        assert_eq!(generation, before.generation + 1);
        assert_eq!(platform.generation(), generation);
        let after = platform.read().expect("a read");
        assert_eq!(after.text.as_deref(), Some(&b"hello"[..]));
        assert_eq!(after.origin.as_deref(), Some("abcdefghijkl"));
        assert!(!after.concealed && !after.transient && after.image.is_none());
        assert_eq!(
            after.generation, generation,
            "the read saw no further change"
        );

        let image = Payload {
            kind: ItemType::Image,
            data: b"\x89PNG\r\n\x1a\nxyz".to_vec(),
        };
        let generation = platform.write(&image, "abcdefghijkl").expect("a write");
        assert_eq!(generation, after.generation + 1);
        let state = state.lock().expect("the fake state");
        assert_eq!(state.prepares, 2);
        assert_eq!(state.data[0].0, IMAGE_TYPE_MACOS);
    }

    /// A pasteboard that the system denies gives `pasteboard_denied`. A
    /// pasteboard that gives no type list is busy: three tries, then
    /// `clipboard_busy`.
    ///
    /// Falsification: map `denies_access` to `Busy` in `read`, and the
    /// first assertion goes RED.
    #[test]
    fn a_refused_pasteboard_names_its_error() {
        let (fake, state) = FakePasteboard::new();
        put(&state, &[(TEXT_TYPE_MACOS, b"secret")]);
        state.lock().expect("the fake state").denied = true;
        let mut platform = MacPlatform::with(Box::new(fake));
        let denied = platform.read();
        assert_eq!(denied, Err(PlatformError::Denied));
        assert_eq!(denied.unwrap_err().code(), "pasteboard_denied");

        {
            let mut state = state.lock().expect("the fake state");
            state.denied = false;
            state.no_types = true;
        }
        let tries = std::cell::Cell::new(0);
        let busy = retry_busy(|| {
            tries.set(tries.get() + 1);
            platform.read()
        });
        assert_eq!(busy, Err(PlatformError::Busy));
        assert_eq!(tries.get(), 3, "three tries");
        assert_eq!(PlatformError::Busy.code(), "clipboard_busy");
        assert_eq!(
            count_reads(&state),
            3,
            "each try observed the count before the refusal"
        );
    }

    /// A pasteboard call that fails ends the request as `clipboard_busy`
    /// after three tries. The platform aborts nothing: a poll that fails
    /// keeps the generation, and a pasteboard that answers again serves
    /// the next request. A write that fails writes no item.
    ///
    /// Falsification: drop the `?` of `change_count` in `poll`, or map
    /// the refusal of `prepare_for_new_contents` to `Ok`, and the case
    /// goes RED.
    #[test]
    fn a_failed_call_is_busy() {
        let (fake, state) = FakePasteboard::new();
        put(&state, &[(TEXT_TYPE_MACOS, b"one")]);
        let mut platform = MacPlatform::with(Box::new(fake));
        let first = platform.read().expect("a read");
        assert_eq!(first.generation, 1);
        state.lock().expect("the fake state").broken = true;

        let tries = std::cell::Cell::new(0);
        let busy = retry_busy(|| {
            tries.set(tries.get() + 1);
            platform.read()
        });
        assert_eq!(busy, Err(PlatformError::Busy));
        assert_eq!(busy.unwrap_err().code(), "clipboard_busy");
        assert_eq!(tries.get(), 3, "three tries");
        let item = Payload {
            kind: ItemType::Text,
            data: b"lost".to_vec(),
        };
        assert_eq!(
            platform.write(&item, "abcdefghijkl"),
            Err(PlatformError::Busy)
        );
        std::thread::sleep(CHANGE_COUNT_POLL);
        platform.pump();
        assert_eq!(
            platform.generation(),
            1,
            "a failed poll keeps the generation"
        );
        assert_eq!(
            count_reads(&state),
            1,
            "the refusals read no count: the first read only"
        );

        state.lock().expect("the fake state").broken = false;
        let again = platform.read().expect("the pasteboard answers again");
        assert_eq!(
            again.text.as_deref(),
            Some(&b"one"[..]),
            "no item was written"
        );
        assert_eq!(again.generation, 1, "no change happened");
        assert_eq!(state.lock().expect("the fake state").prepares, 0);
    }

    /// An Objective-C exception raised inside a guarded sequence ends
    /// the call as `clipboard_busy`. The process goes on. A sequence
    /// without an exception gives its value.
    ///
    /// The test raises the exception, as AppKit raises one for a
    /// communication error of the pasteboard. The fake pasteboard cannot
    /// raise one through the seam: the guard sits below the seam, in
    /// `GeneralPasteboard`.
    ///
    /// Falsification: map the caught exception to `Failed` in `guarded`,
    /// and the first assertion goes RED.
    #[test]
    fn a_raised_exception_is_busy() {
        use objc2_foundation::{NSException, NSString};
        let raised = GeneralPasteboard::guarded(|| -> u8 {
            let exception = NSException::new(
                &NSString::from_str("NSPasteboardCommunicationException"),
                Some(&NSString::from_str("the pasteboard server gave no answer")),
                None,
            )
            .expect("an exception object");
            exception.raise()
        });
        assert_eq!(raised, Err(PlatformError::Busy));
        assert_eq!(raised.unwrap_err().code(), "clipboard_busy");
        assert_eq!(
            GeneralPasteboard::guarded(|| 7u8),
            Ok(7),
            "a sequence without an exception gives its value"
        );
    }

    /// The exception guard writes one catalog line at `warn`. The line
    /// holds the reason of the exception in the template of the catalog.
    /// A sequence without an exception writes no line.
    ///
    /// Falsification: put back a free-text `tracing::warn!` in
    /// `guarded`, and the line assertion goes RED.
    #[test]
    fn a_raised_exception_writes_the_catalog_line() {
        use objc2_foundation::{NSException, NSString};
        let (raised, lines) = lptr_log::capture::lines(|| {
            GeneralPasteboard::guarded(|| -> u8 {
                let exception = NSException::new(
                    &NSString::from_str("NSPasteboardCommunicationException"),
                    Some(&NSString::from_str("the pasteboard server gave no answer")),
                    None,
                )
                .expect("an exception object");
                exception.raise()
            })
        });
        assert_eq!(raised, Err(PlatformError::Busy));
        assert_eq!(
            lines,
            vec![(
                tracing::Level::WARN,
                "the pasteboard raised an exception: the pasteboard server gave no answer"
                    .to_string()
            )],
            "one catalog line"
        );
        assert_eq!(
            lptr_log::catalog::CLIPBOARD_PASTEBOARD_EXCEPTION.level,
            tracing::Level::WARN
        );
        let (value, quiet) = lptr_log::capture::lines(|| GeneralPasteboard::guarded(|| 7u8));
        assert_eq!(value, Ok(7));
        assert!(quiet.is_empty(), "no line without an exception: {quiet:?}");
    }

    /// The marks and the origin come from the type list. A text with an
    /// image gives both. An item of another program has no origin.
    #[test]
    fn marks_and_origin_come_from_the_types() {
        let (fake, state) = FakePasteboard::new();
        put(
            &state,
            &[
                (TEXT_TYPE_MACOS, b"pw"),
                (IMAGE_TYPE_MACOS, b"\x89PNG"),
                (CONCEALED_TYPE_MACOS, b""),
                (TRANSIENT_TYPE_MACOS, b""),
                (ORIGIN_TYPE_MACOS, b"abcdefghijkl"),
            ],
        );
        let mut platform = MacPlatform::with(Box::new(fake));
        let read = platform.read().expect("a read");
        assert!(read.concealed && read.transient);
        assert_eq!(read.text.as_deref(), Some(&b"pw"[..]));
        assert_eq!(read.image.as_deref(), Some(&b"\x89PNG"[..]));
        assert_eq!(read.origin.as_deref(), Some("abcdefghijkl"));

        put(
            &state,
            &[(TEXT_TYPE_MACOS, b"plain"), ("public.rtf", b"{}")],
        );
        let read = platform.read().expect("a read");
        assert!(!read.concealed && !read.transient);
        assert_eq!(read.origin, None);
        assert_eq!(read.image, None);
        assert_eq!(read.generation, 2, "the put was one change");

        put(&state, &[]);
        let read = platform.read().expect("a read");
        assert!(read.is_empty());
    }
}
