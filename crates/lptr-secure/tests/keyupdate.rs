//! Tests of the key update policy over a real TLS session.
//!
//! Every case runs a real linked handshake over an in-memory duplex
//! stream. The dialer end drives the policy, exactly as the session task
//! does: it reports every frame that it writes, and it then asks the
//! policy to update the keys.
//!
//! The inner stream of the dialer counts the bytes that reach the wire.
//! The count proves that the KeyUpdate record left the buffer of the TLS
//! stack. A refresh without a flush leaves the record in that buffer.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use data_encoding::{BASE32_NOPAD, BASE64};
use lptr_identity::{DeviceId, DeviceSigner, SoftwareSigner};
use lptr_secure::config::client_config;
use lptr_secure::mux::MuxEvent;
use lptr_secure::session::{Session, read_frame, write_frame};
use lptr_secure::verifier::{ClientPolicy, LinkGate, TrustLookup, TrustState};
use lptr_secure::{
    DialKind, KeyUpdatePolicy, SecureError, ServerConfigs, SessionMode, TrafficKeys, accept,
    connect,
};
use tokio::io::{AsyncWriteExt, DuplexStream, duplex};
use tokio_rustls::{client, server};

/// The buffer size of the in-memory connection.
///
/// The large-frame case holds three items in the buffer at the same time.
/// They are a 60 KiB frame, a key update record, and one more frame.
const DUPLEX_SIZE: usize = 1 << 18;

/// The volume trigger of the cases, in bytes.
const TEST_BYTES_TRIGGER: u64 = 4096;

/// The time trigger of the cases.
const TEST_TIME_TRIGGER: Duration = Duration::from_secs(60);

/// The payload of one ordinary test frame.
const FRAME_PAYLOAD: usize = 2000;

/// The payload of one small frame of the counting case.
const SMALL_PAYLOAD: usize = 100;

/// How many small frames the counting case writes.
const SMALL_FRAME_COUNT: usize = 10;

/// The payload of the large frame, 60 KiB.
const LARGE_PAYLOAD: usize = 60 * 1024;

/// The debug line of one key update.
const UPDATE_LINE: &str = "key update sent";

// ---------------------------------------------------------------------------
// Log capture
// ---------------------------------------------------------------------------

/// The captured lines of one case.
type Lines = Arc<Mutex<Vec<String>>>;

/// A subscriber that keeps the text of every event.
///
/// The crate keeps its own capture subscriber inside the library, where an
/// integration test cannot reach it. This copy serves this file. It needs
/// no subscriber crate.
struct CaptureSubscriber {
    /// One line per event: the level and the fields.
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

/// Return an empty line store.
fn lines() -> Lines {
    Arc::new(Mutex::new(Vec::new()))
}

/// Count the captured lines that hold the given text.
fn count_lines(lines: &Lines, needle: &str) -> usize {
    lines
        .lock()
        .expect("the capture lock must hold")
        .iter()
        .filter(|line| line.contains(needle))
        .count()
}

/// Return every captured line as one text.
fn captured(lines: &Lines) -> String {
    lines.lock().expect("the capture lock must hold").join("\n")
}

// ---------------------------------------------------------------------------
// A stream that counts the bytes on the wire
// ---------------------------------------------------------------------------

/// A duplex stream that counts every byte this end writes.
///
/// The count reads the wire, not the buffer of the TLS stack. A record
/// that the stack holds back therefore never reaches the count.
struct CountingStream {
    /// The stream under the counter.
    inner: DuplexStream,
    /// The bytes that this end wrote.
    written: Arc<AtomicUsize>,
}

impl tokio::io::AsyncRead for CountingStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for CountingStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let result = std::pin::Pin::new(&mut self.inner).poll_write(cx, data);
        if let std::task::Poll::Ready(Ok(count)) = &result {
            self.written.fetch_add(*count, Ordering::Relaxed);
        }
        result
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// The two ends of one session
// ---------------------------------------------------------------------------

/// A trust store over a fixed set of keys.
struct TestTrust {
    /// The keys that answer `Known`.
    known: Vec<Vec<u8>>,
}

impl TrustLookup for TestTrust {
    fn lookup(&self, spki_der: &[u8]) -> TrustState {
        if self.known.iter().any(|key| key == spki_der) {
            TrustState::Known
        } else {
            TrustState::Unknown
        }
    }
}

/// A link gate that refuses every link dial.
struct ClosedGate;

impl LinkGate for ClosedGate {
    fn may_link_now(&self) -> bool {
        false
    }
}

/// One end of a test: a signer and its public key.
struct Party {
    /// The device signer of this end.
    signer: Arc<SoftwareSigner>,
    /// The SubjectPublicKeyInfo DER of the signer key.
    spki: Vec<u8>,
}

impl Party {
    /// Build an end with a fresh key.
    fn new() -> Self {
        let signer = Arc::new(SoftwareSigner::generate().expect("the key must generate"));
        let spki = signer.public_key().into_bytes();
        Self { signer, spki }
    }

    /// Return the signer as the shared interface.
    fn signer(&self) -> Arc<dyn DeviceSigner> {
        Arc::clone(&self.signer) as Arc<dyn DeviceSigner>
    }

    /// Return the Device ID of this end.
    fn device_id(&self) -> DeviceId {
        DeviceId::from_spki(&self.spki)
    }

    /// Return the private key of this end as a PKCS#8 document.
    fn private_key(&self) -> Vec<u8> {
        let document = self.signer.to_pkcs8().expect("the key must export");
        let bytes: &[u8] = document.as_ref();
        bytes.to_vec()
    }
}

/// One linked session over a duplex stream, with the wire counter.
struct Link {
    /// The stream of the dialer. The cases drive the policy on it.
    dial: client::TlsStream<CountingStream>,
    /// The stream of the listener. It stands for the peer.
    listen: server::TlsStream<DuplexStream>,
    /// The bytes that the dialer wrote to the wire.
    written: Arc<AtomicUsize>,
    /// The private key of both ends, for the leak scan.
    keys: Vec<Vec<u8>>,
    /// The Device ID of the listener.
    listener_id: DeviceId,
}

impl Link {
    /// Return the bytes that the dialer wrote so far.
    fn written(&self) -> usize {
        self.written.load(Ordering::Relaxed)
    }
}

/// Run one linked handshake and return both ends.
async fn paired_link() -> Link {
    let dialer = Party::new();
    let listener = Party::new();
    let listener_id = listener.device_id();

    let client_cfg = client_config(dialer.signer(), ClientPolicy::Target(listener_id.clone()))
        .expect("the dialer configuration must build");
    let configs = ServerConfigs::new(
        listener.signer(),
        Arc::new(TestTrust {
            known: vec![dialer.spki.clone()],
        }),
        Arc::new(ClosedGate),
    )
    .expect("the listener configurations must build");

    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let written = Arc::new(AtomicUsize::new(0));
    let client_io = CountingStream {
        inner: client_io,
        written: Arc::clone(&written),
    };

    let listen = tokio::spawn(async move { accept(server_io, &configs).await });
    let (dial, outcome) = connect(client_io, client_cfg, DialKind::Linked)
        .await
        .expect("the dial must complete");
    let (listen, _) = listen
        .await
        .expect("the listen task must finish")
        .expect("the listen must complete");

    assert_eq!(outcome.mode(), SessionMode::Linked);
    Link {
        dial,
        listen,
        written,
        keys: vec![dialer.private_key(), listener.private_key()],
        listener_id,
    }
}

/// Return one frame of the given payload size.
fn test_frame(session: &mut Session, stream_id: u32, size: usize) -> Vec<u8> {
    session
        .mux_mut()
        .build_data_frame(stream_id, &vec![0xa5; size])
        .expect("the data frame must build")
}

/// Assert that the captured log holds no private key of the session.
///
/// The scan covers five forms: base64, base32 without padding,
/// hexadecimal, the decimal list of `Debug`, and the raw bytes.
fn assert_no_key_material(link: &Link, log: &str) {
    let lower = log.to_ascii_lowercase();
    for key in &link.keys {
        let base64 = BASE64.encode(key);
        let base32 = BASE32_NOPAD.encode(key).to_ascii_lowercase();
        let hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
        let decimal = format!("{key:?}");
        assert!(!log.contains(&base64), "the log holds no base64 key: {log}");
        assert!(!lower.contains(&base32), "the log holds no base32 key");
        assert!(!lower.contains(&hex), "the log holds no hexadecimal key");
        assert!(!log.contains(&decimal), "the log holds no decimal key");
        assert!(
            !holds_bytes(log.as_bytes(), key),
            "the log holds no raw key byte"
        );
    }
}

/// Report whether a byte sequence holds another one.
///
/// An empty needle answers false. `windows` panics on a length of zero, so
/// the guard keeps a failed assertion out of a panic.
fn holds_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

// ---------------------------------------------------------------------------
// The cases
// ---------------------------------------------------------------------------

/// The volume trigger sends exactly one key update, and the peer reads on.
///
/// The case writes four frames and drives the policy after each one, as
/// the session task does. The third frame crosses the lowered trigger. The
/// wire counter must grow at that point, because the flush puts the record
/// on the wire. The fourth frame proves that the peer still reads after
/// the key install.
///
/// Falsification: drop the `stream.flush()` of `update_if_due`. The
/// KeyUpdate record then stays in the buffer of the TLS stack. The wire
/// counter does not grow, and the case goes RED.
#[tokio::test]
async fn trigger_fires() {
    let store = lines();
    let guard = tracing::subscriber::set_default(CaptureSubscriber {
        lines: Arc::clone(&store),
    });

    let mut link = paired_link().await;
    let mut policy = KeyUpdatePolicy::with_triggers(TEST_BYTES_TRIGGER, TEST_TIME_TRIGGER);
    let mut session = Session::new(link.listener_id.clone(), SessionMode::Linked, true);
    let stream_id = session
        .mux_mut()
        .open_stream("test")
        .expect("the stream must open");

    let mut updates = 0;
    for round in 1..=4 {
        let frame = test_frame(&mut session, stream_id, FRAME_PAYLOAD);
        policy
            .write_frame(&mut link.dial, &frame)
            .await
            .expect("the frame must go out");

        let before = link.written();
        if policy
            .update_if_due(&mut link.dial)
            .await
            .expect("the key update must succeed")
        {
            updates += 1;
            assert!(
                link.written() > before,
                "the key update record must leave the buffer in round {round}"
            );
        }

        let received = read_frame(&mut link.listen)
            .await
            .expect("the peer must read the frame");
        assert_eq!(received, frame, "the frame of round {round} must be intact");
    }

    assert_eq!(updates, 1, "the trigger must fire once over four frames");
    assert_eq!(
        count_lines(&store, UPDATE_LINE),
        1,
        "the sending end must write one key update line"
    );
    drop(guard);
    assert_no_key_material(&link, &captured(&store));
}

/// A large frame in flight survives the key update.
///
/// The dialer opens a stream and writes a 60 KiB frame. It crosses the
/// trigger while that frame still waits in the connection. It then writes
/// one more frame. The multiplexer of the peer must then see three events
/// in order. They are the open, the large payload, and the second one.
///
/// Falsification: drop the byte count of `KeyUpdatePolicy::record_sent`.
/// The volume trigger then never fires, and the case goes RED on the
/// update of the large frame. A dropped flush does not falsify this case:
/// the write of the tail frame carries the pending record out.
#[tokio::test]
async fn large_frame_intact() {
    let store = lines();
    let guard = tracing::subscriber::set_default(CaptureSubscriber {
        lines: Arc::clone(&store),
    });

    let mut link = paired_link().await;
    let mut policy = KeyUpdatePolicy::with_triggers(TEST_BYTES_TRIGGER, TEST_TIME_TRIGGER);
    let mut dial_session = Session::new(link.listener_id.clone(), SessionMode::Linked, true);
    let mut listen_session = Session::new(link.listener_id.clone(), SessionMode::Linked, false);

    let stream_id = dial_session
        .mux_mut()
        .open_stream("test")
        .expect("the stream must open");
    let open = dial_session
        .mux()
        .build_open_stream(stream_id, "test")
        .expect("the open frame must build");
    policy
        .write_frame(&mut link.dial, &open)
        .await
        .expect("the open frame must go out");

    // The large frame goes out and stays in the connection. The peer reads
    // nothing yet, so the update fires while the frame is in flight.
    let large = test_frame(&mut dial_session, stream_id, LARGE_PAYLOAD);
    policy
        .write_frame(&mut link.dial, &large)
        .await
        .expect("the large frame must go out");
    assert!(
        policy
            .update_if_due(&mut link.dial)
            .await
            .expect("the key update must succeed"),
        "the large frame must cross the volume trigger"
    );

    let tail = test_frame(&mut dial_session, stream_id, FRAME_PAYLOAD);
    policy
        .write_frame(&mut link.dial, &tail)
        .await
        .expect("the tail frame must go out");

    // The peer reads the three frames in order. The key update record sits
    // between the second and the third, and it stays invisible here.
    let event = next_event(&mut link.listen, &mut listen_session).await;
    match event {
        Some(MuxEvent::StreamOpened {
            stream_id: opened,
            purpose,
        }) => {
            assert_eq!(opened, stream_id);
            assert_eq!(purpose, "test");
        }
        other => panic!("the peer must see the open of the stream: {other:?}"),
    }
    match next_event(&mut link.listen, &mut listen_session).await {
        Some(MuxEvent::Data {
            stream_id: id,
            data,
        }) => {
            assert_eq!(id, stream_id, "the large frame must keep its stream");
            assert_eq!(data, vec![0xa5; LARGE_PAYLOAD], "the payload must be whole");
        }
        other => panic!("the peer must see the large payload: {other:?}"),
    }
    match next_event(&mut link.listen, &mut listen_session).await {
        Some(MuxEvent::Data {
            stream_id: id,
            data,
        }) => {
            assert_eq!(id, stream_id, "the tail frame must keep its stream");
            assert_eq!(data.len(), FRAME_PAYLOAD, "the tail payload must be whole");
        }
        other => panic!("the peer must see the tail payload: {other:?}"),
    }

    assert_eq!(count_lines(&store, UPDATE_LINE), 1);
    drop(guard);
    assert_no_key_material(&link, &captured(&store));
}

/// The volume count holds the length prefix of every frame.
///
/// The codec writes a two-byte length prefix before each frame. The
/// prefix travels inside the TLS records, so it is application data. The
/// case writes ten small frames and adds up what the writer reports. The
/// total must be ten times the prefix and the body.
///
/// The trigger of the case is that exact total. The tenth frame must
/// therefore fire it. A count without the prefix stays 20 bytes under the
/// trigger, so nothing fires.
///
/// Falsification: count `frame.len()` in place of the wire count in
/// `KeyUpdatePolicy::write_frame` (keyupdate.rs). The policy then stays
/// 20 bytes under the trigger, nothing fires, and the case goes RED. A
/// second mutation: return `frame.len()` from
/// `lptr_secure::session::write_frame`. The total then misses 20 bytes
/// and the case goes RED again.
#[tokio::test]
async fn the_volume_count_holds_the_frame_prefix() {
    let mut link = paired_link().await;
    let mut session = Session::new(link.listener_id.clone(), SessionMode::Linked, true);
    let stream_id = session
        .mux_mut()
        .open_stream("test")
        .expect("the stream must open");
    // Every round builds its own frame. The mux takes the credit of one
    // frame per round, so the count follows ten real frames.
    let frame_len = lptr_proto::INNER_HEADER_LEN + SMALL_PAYLOAD;
    let wire = SMALL_FRAME_COUNT * (lptr_proto::FRAME_LEN_SIZE + frame_len);

    let mut policy = KeyUpdatePolicy::with_triggers(wire as u64, TEST_TIME_TRIGGER);
    let mut total = 0;
    let mut fired = 0;
    for round in 1..=SMALL_FRAME_COUNT {
        let frame = test_frame(&mut session, stream_id, SMALL_PAYLOAD);
        assert_eq!(frame.len(), frame_len, "every frame holds one header");
        let sent = policy
            .write_frame(&mut link.dial, &frame)
            .await
            .expect("the frame must go out");
        total += sent;
        if policy
            .update_if_due(&mut link.dial)
            .await
            .expect("the key update must succeed")
        {
            fired += 1;
            assert_eq!(round, SMALL_FRAME_COUNT, "only the last frame may fire");
        }
    }

    assert_eq!(total, wire, "the count must hold the prefix of every frame");
    assert_eq!(fired, 1, "the exact volume must fire the trigger once");
}

/// An idle session sends no key update.
///
/// The time trigger needs one application record after the last key
/// install. The case holds the session past the lowered trigger without
/// any record, so nothing leaves the connection. One record then makes the
/// same elapsed time fire, which shows that the trigger itself works.
///
/// Falsification: drop the `record_since` condition from
/// `KeyUpdatePolicy::is_due`. The idle session then sends an update, the
/// wire counter grows, and the case goes RED.
#[tokio::test(start_paused = true)]
async fn idle_session_no_update() {
    let store = lines();
    let guard = tracing::subscriber::set_default(CaptureSubscriber {
        lines: Arc::clone(&store),
    });

    let mut link = paired_link().await;
    let mut policy = KeyUpdatePolicy::with_triggers(TEST_BYTES_TRIGGER, TEST_TIME_TRIGGER);

    // Ten times the trigger passes with no application record.
    tokio::time::advance(TEST_TIME_TRIGGER * 10).await;
    let idle_mark = link.written();
    assert!(
        !policy
            .update_if_due(&mut link.dial)
            .await
            .expect("the idle check must succeed"),
        "an idle session must send no key update"
    );
    assert_eq!(
        link.written(),
        idle_mark,
        "an idle session must write no byte"
    );
    assert_eq!(count_lines(&store, UPDATE_LINE), 0);
    assert!(
        policy.time_deadline().is_none(),
        "an idle policy must name no deadline"
    );

    // One application record makes the same elapsed time fire.
    let mut session = Session::new(link.listener_id.clone(), SessionMode::Linked, true);
    let stream_id = session
        .mux_mut()
        .open_stream("test")
        .expect("the stream must open");
    let frame = test_frame(&mut session, stream_id, SMALL_PAYLOAD);
    policy
        .write_frame(&mut link.dial, &frame)
        .await
        .expect("the record must go out");
    assert!(
        policy.time_deadline().is_some(),
        "a record must give the policy its deadline"
    );
    let record_mark = link.written();
    assert!(
        policy
            .update_if_due(&mut link.dial)
            .await
            .expect("the key update must succeed"),
        "the time trigger must fire after one record"
    );
    assert!(
        link.written() > record_mark,
        "the update must reach the wire"
    );
    assert_eq!(count_lines(&store, UPDATE_LINE), 1);
    drop(guard);
    assert_no_key_material(&link, &captured(&store));
}

/// A flood of key update requests closes the session.
///
/// The TLS stack of this channel accepts at most 32 key update requests
/// between two application records. The case first proves the reset: 32
/// requests and one record pass. It then sends 33 requests without a
/// record, and the next read of this end fails.
///
/// The trigger rules of the policy keep a healthy peer far below the
/// bound. The time trigger needs an application record.
///
/// Falsification: make `read_frame` swallow the failure of the stream and
/// answer an empty frame. The read then reports no failure and the case
/// goes RED.
#[tokio::test]
async fn request_bound() {
    let mut link = paired_link().await;
    let frame = vec![0u8; 8];

    // 32 requests and one record. The record resets the counter.
    for _ in 0..32 {
        request_key_update(&mut link.listen).await;
    }
    write_frame(&mut link.listen, &frame)
        .await
        .expect("the peer record must go out");
    let received = read_frame(&mut link.dial)
        .await
        .expect("32 requests must leave the session open");
    assert_eq!(received, frame);

    // 33 requests without a record. The bound closes the session.
    for _ in 0..33 {
        request_key_update(&mut link.listen).await;
    }
    write_frame(&mut link.listen, &frame)
        .await
        .expect("the peer record must go out");
    let error = read_frame(&mut link.dial)
        .await
        .expect_err("33 requests must close the session");
    match error {
        SecureError::Io { ref source, .. } => {
            let tls = source
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>());
            assert!(
                matches!(
                    tls,
                    Some(rustls::Error::PeerMisbehaved(
                        rustls::PeerMisbehaved::TooManyKeyUpdateRequests
                    ))
                ),
                "the session must close on the request bound: {error}"
            );
        }
        other => panic!("the session must close with a stream failure: {other}"),
    }
}

/// Send one key update request from the peer end.
async fn request_key_update(stream: &mut server::TlsStream<DuplexStream>) {
    stream
        .refresh_traffic_keys()
        .expect("the peer must refresh its keys");
    stream.flush().await.expect("the request must go out");
}

/// Read one frame of the peer and return the event of its multiplexer.
async fn next_event(
    stream: &mut server::TlsStream<DuplexStream>,
    session: &mut Session,
) -> Option<MuxEvent> {
    let frame = read_frame(stream)
        .await
        .expect("the peer must read a frame");
    session
        .mux_mut()
        .process_frame(&frame)
        .expect("the frame must pass the multiplexer")
}
