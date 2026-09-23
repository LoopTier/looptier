//! Shared helpers of the link tests.
//!
//! The helpers build the Points of a case, the stores of one Point, and a
//! capture of the log lines of the trust crate.

use lptr_identity::{DeviceId, DeviceSigner, SoftwareSigner, SpkiDer};
use lptr_secure::{HandshakeOutcome, SessionMode};
use lptr_trust::link::LinkManager;
use lptr_trust::store::{FailureCounter, TrustStore};
use std::path::Path;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

/// The exporter material that stands for one handshake.
#[allow(dead_code)]
pub const MATERIAL: [u8; 32] = [7u8; 32];

/// One Point of a case.
#[allow(dead_code)]
pub struct Point {
    /// The public key of the Point.
    pub spki: SpkiDer,
    /// The Device ID that the key derives.
    pub id: DeviceId,
}

/// Build a Point with a fresh key.
#[allow(dead_code)]
pub fn make_point() -> Point {
    let signer = SoftwareSigner::generate().expect("the key must generate");
    let spki = signer.public_key();
    let id = DeviceId::from_spki(spki.as_bytes());
    Point { spki, id }
}

/// Build the outcome of a link handshake with one peer.
///
/// `material` stands for the exporter bytes of the handshake. `None`
/// stands for a handshake that gave no bytes. A flow then fails at the
/// start of its verification.
#[allow(dead_code)]
pub fn outcome_with(peer: &Point, material: Option<[u8; 32]>) -> HandshakeOutcome {
    HandshakeOutcome::from_parts(peer.spki.clone(), SessionMode::LinkOnly, material)
}

/// The stores of one Point.
#[allow(dead_code)]
pub struct Stores {
    /// The link manager of the Point.
    pub manager: Arc<Mutex<LinkManager>>,
    /// The trust store of the Point.
    pub trust: Arc<Mutex<TrustStore>>,
    /// The data directory of the stores.
    pub dir: TempDir,
}

/// Build the stores of one Point in a new temporary directory.
#[allow(dead_code)]
pub fn make_stores(local: &DeviceId) -> Stores {
    let dir = TempDir::new().expect("the data directory must exist");
    let trust = Arc::new(Mutex::new(
        TrustStore::load(dir.path().to_path_buf()).expect("the trust store must load"),
    ));
    let counter = Arc::new(Mutex::new(FailureCounter::load(dir.path().to_path_buf())));
    let manager = Arc::new(Mutex::new(LinkManager::new(
        local.clone(),
        Arc::clone(&trust),
        counter,
    )));
    Stores {
        manager,
        trust,
        dir,
    }
}

/// Make every later save of one store file fail.
///
/// A directory takes the name of the file. The last step of a save
/// renames a temporary file to that name, and that rename then fails.
/// The check holds for every user, the super-user too.
#[allow(dead_code)]
pub fn break_file(dir: &Path, name: &str) {
    let path = dir.join(name);
    if path.is_file() {
        std::fs::remove_file(&path).expect("the old file must go");
    }
    std::fs::create_dir(&path).expect("the directory must take the name of the file");
}

// ---------------------------------------------------------------------------
// Log capture
// ---------------------------------------------------------------------------

/// The captured log lines of one case.
#[allow(dead_code)]
pub type Lines = Arc<Mutex<Vec<String>>>;

/// A subscriber that keeps every event as one line.
///
/// The line holds the level and every field as `name=value`. The value
/// of a field with the display form holds that form.
struct CaptureSubscriber {
    /// The lines of the case.
    lines: Lines,
}

/// A field visitor that writes one event into one line.
struct LineVisitor(String);

impl tracing::field::Visit for LineVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}={value:?} ", field.name()));
    }
}

impl tracing::Subscriber for CaptureSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut visitor = LineVisitor(format!("{} ", event.metadata().level()));
        event.record(&mut visitor);
        if let Ok(mut lines) = self.lines.lock() {
            lines.push(visitor.0);
        }
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

/// Capture the log lines of this thread until the guard drops.
///
/// A case of the tokio test runtime runs every task on the thread of
/// the case. The capture therefore holds the lines of those tasks too.
#[allow(dead_code)]
pub fn capture() -> (Lines, tracing::subscriber::DefaultGuard) {
    let lines: Lines = Arc::new(Mutex::new(Vec::new()));
    let guard = tracing::subscriber::set_default(CaptureSubscriber {
        lines: Arc::clone(&lines),
    });
    (lines, guard)
}

/// Return every captured line that holds each of the texts.
#[allow(dead_code)]
pub fn lines_with(lines: &Lines, needles: &[&str]) -> Vec<String> {
    lines
        .lock()
        .expect("the capture lock must hold")
        .iter()
        .filter(|line| needles.iter().all(|needle| line.contains(needle)))
        .cloned()
        .collect()
}

/// Drop every captured line.
#[allow(dead_code)]
pub fn clear(lines: &Lines) {
    lines.lock().expect("the capture lock must hold").clear();
}
