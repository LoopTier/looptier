//! The fake clipboards of the tests.
//!
//! [`MemoryPlatform`] holds the item in memory for the unit tests.
//! [`FilePlatform`] holds it in a folder, so a black-box test can set the
//! clipboard of a Service process and read it back. The folder holds one
//! file per part of the item:
//!
//! - `text`: the text bytes.
//! - `image`: the PNG bytes.
//! - `origin`: the value of the origin mark.
//! - `concealed` and `transient`: present when the item carries the mark.
//!
//! A missing file is a missing part. An empty folder is an empty
//! clipboard. Both fakes count their writes.

use super::{Payload, Platform, PlatformError, Snapshot};
use crate::clip_msg::ItemType;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// The variable that names the folder of the file clipboard.
///
/// A Service of a test build with this variable uses [`FilePlatform`].
pub const FILE_PLATFORM_VAR: &str = "LPTR_TEST_CLIPBOARD_DIR";

/// The variable that leaves the clipboard provider out of a Service.
///
/// A Service of a test build with the value `1` registers no clipboard
/// provider. The gate then refuses a clipboard stream with
/// `no_provider`.
pub const NO_PROVIDER_VAR: &str = "LPTR_TEST_CLIPBOARD_OFF";

/// The file of the text part.
pub const TEXT_FILE: &str = "text";
/// The file of the image part.
pub const IMAGE_FILE: &str = "image";
/// The file of the origin mark.
pub const ORIGIN_FILE: &str = "origin";
/// The file of the concealed mark.
pub const CONCEALED_FILE: &str = "concealed";
/// The file of the transient mark.
pub const TRANSIENT_FILE: &str = "transient";

/// A clipboard in memory.
#[derive(Debug, Default)]
pub struct MemoryPlatform {
    /// The current item.
    item: Mutex<Snapshot>,
    /// The number of writes.
    writes: AtomicU64,
    /// The error of every call, when a test sets one.
    fail: Mutex<Option<PlatformError>>,
}

impl MemoryPlatform {
    /// Build an empty clipboard.
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace the item, as a program of the Target does.
    pub fn put(&self, item: Snapshot) {
        if let Ok(mut current) = self.item.lock() {
            *current = item;
        }
    }

    /// The current item.
    pub fn item(&self) -> Snapshot {
        self.item
            .lock()
            .map(|item| item.clone())
            .unwrap_or_default()
    }

    /// The number of writes.
    pub fn writes(&self) -> u64 {
        self.writes.load(Ordering::SeqCst)
    }

    /// Make every later call fail with this error.
    pub fn fail_with(&self, error: Option<PlatformError>) {
        if let Ok(mut fail) = self.fail.lock() {
            *fail = error;
        }
    }

    /// The error that a test set, if any.
    fn failure(&self) -> Option<PlatformError> {
        self.fail.lock().ok().and_then(|fail| fail.clone())
    }
}

impl Platform for MemoryPlatform {
    fn read(&self) -> Result<Snapshot, PlatformError> {
        if let Some(error) = self.failure() {
            return Err(error);
        }
        Ok(self.item())
    }

    fn write(&self, item: &Payload, origin: &str) -> Result<(), PlatformError> {
        if let Some(error) = self.failure() {
            return Err(error);
        }
        self.put(snapshot_of(item, origin));
        self.writes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// The item that a write leaves on the clipboard.
fn snapshot_of(item: &Payload, origin: &str) -> Snapshot {
    let mut snapshot = Snapshot {
        origin: Some(origin.to_string()),
        ..Snapshot::default()
    };
    match item.kind {
        ItemType::Text => snapshot.text = Some(item.data.clone()),
        ItemType::Image => snapshot.image = Some(item.data.clone()),
    }
    snapshot
}

/// A clipboard in a folder.
#[derive(Debug)]
pub struct FilePlatform {
    /// The folder of the item.
    dir: PathBuf,
}

impl FilePlatform {
    /// Use this folder as the clipboard.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// The file clipboard that [`FILE_PLATFORM_VAR`] names, if any.
    pub fn from_env() -> Option<Self> {
        let dir = std::env::var_os(FILE_PLATFORM_VAR)?;
        (!dir.is_empty()).then(|| Self::new(dir))
    }

    /// Write one item into a folder, as a program of the Target does.
    pub fn put(dir: &Path, item: &Snapshot) -> std::io::Result<()> {
        for name in [
            TEXT_FILE,
            IMAGE_FILE,
            ORIGIN_FILE,
            CONCEALED_FILE,
            TRANSIENT_FILE,
        ] {
            match std::fs::remove_file(dir.join(name)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        if let Some(text) = &item.text {
            std::fs::write(dir.join(TEXT_FILE), text)?;
        }
        if let Some(image) = &item.image {
            std::fs::write(dir.join(IMAGE_FILE), image)?;
        }
        if let Some(origin) = &item.origin {
            std::fs::write(dir.join(ORIGIN_FILE), origin)?;
        }
        if item.concealed {
            std::fs::write(dir.join(CONCEALED_FILE), b"")?;
        }
        if item.transient {
            std::fs::write(dir.join(TRANSIENT_FILE), b"")?;
        }
        Ok(())
    }

    /// Read one part of the item, or nothing when the file is missing.
    fn part(&self, name: &str) -> Result<Option<Vec<u8>>, PlatformError> {
        match std::fs::read(self.dir.join(name)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(PlatformError::Failed(error.to_string())),
        }
    }
}

impl Platform for FilePlatform {
    fn read(&self) -> Result<Snapshot, PlatformError> {
        Ok(Snapshot {
            text: self.part(TEXT_FILE)?,
            image: self.part(IMAGE_FILE)?,
            origin: self
                .part(ORIGIN_FILE)?
                .and_then(|value| super::origin_from_mark(&value)),
            concealed: self.part(CONCEALED_FILE)?.is_some(),
            transient: self.part(TRANSIENT_FILE)?.is_some(),
        })
    }

    fn write(&self, item: &Payload, origin: &str) -> Result<(), PlatformError> {
        Self::put(&self.dir, &snapshot_of(item, origin))
            .map_err(|error| PlatformError::Failed(error.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A write leaves the data and the origin mark, and no other mark.
    #[test]
    fn a_write_leaves_the_origin_mark() {
        let dir = tempfile::tempdir().expect("a temporary folder");
        FilePlatform::put(
            dir.path(),
            &Snapshot {
                text: Some(b"old".to_vec()),
                concealed: true,
                ..Snapshot::default()
            },
        )
        .expect("put");
        let platform = FilePlatform::new(dir.path());
        let item = Payload {
            kind: ItemType::Text,
            data: b"new".to_vec(),
        };
        platform.write(&item, "abcdefghijkl").expect("write");
        let read = platform.read().expect("read");
        assert_eq!(read.text.as_deref(), Some(&b"new"[..]));
        assert_eq!(read.origin.as_deref(), Some("abcdefghijkl"));
        assert!(!read.concealed && !read.transient && read.image.is_none());

        let memory = MemoryPlatform::new();
        memory.write(&item, "abcdefghijkl").expect("write");
        assert_eq!(memory.item(), read);
        assert_eq!(memory.writes(), 1);
    }
}
