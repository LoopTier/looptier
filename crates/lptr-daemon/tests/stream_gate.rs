//! Simulation tests for the stream gate of a linked session.
//!
//! The tests run one Service over a tokio duplex stream. No real
//! network takes part. The Service is the Target: it holds the trust
//! store that decides every stream. The other end is a Controller that
//! the test drives frame by frame, because no capability command
//! exists yet.

mod common;

use common::{Party, seed_trust};
use lptr_daemon::session_lifecycle::{AdmissionError, SessionRequest};
use lptr_daemon::{
    Capability, Daemon, LinkOnlyEnd, Provider, StreamMsg, decode_stream_msg, run_session,
};
use lptr_secure::SessionMode;
use lptr_secure::mux::MuxEvent;
use lptr_secure::session::{Session, read_frame, write_frame};
use lptr_trust::store::{ControlGrant, ControlLink, PeerRecord};
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::duplex;
use tokio_rustls::client;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::util::SubscriberInitExt;

/// The buffer size of the in-memory connection.
const DUPLEX_SIZE: usize = 64 * 1024;

/// The bound for one answer of the gate.
///
/// The refusal must reach the Controller well inside this time.
const ANSWER_DEADLINE: Duration = Duration::from_secs(5);

/// The six capability purposes, in the order of the security model.
const CAPABILITY_PURPOSES: [&str; 6] =
    ["screen", "terminal", "files", "clipboard", "agent", "input"];

/// The bound of a revocation: the Sessions of the Point close inside it.
const REVOKE_BOUND: Duration = Duration::from_secs(5);

/// The wait for a connection of the peer to reach its waiting state.
const STATE_WAIT: Duration = Duration::from_secs(5);

/// The time that a held Session task waits after its stream release.
const COMPLETION_DELAY: Duration = Duration::from_millis(300);

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The relation that the Target records for the Controller.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Relation {
    /// The Target controls the peer. The peer holds no grant.
    ControlLink,
    /// The peer controls the Target. The peer holds a grant.
    Grant,
    /// Both directions. The peer holds a grant, and the Target controls
    /// the peer.
    Both,
}

/// A provider that serves one capability and does no work.
struct StubProvider(Capability);

impl Provider for StubProvider {
    fn capability(&self) -> Capability {
        self.0
    }
}

/// A log sink that keeps every byte of the captured log.
#[derive(Clone)]
struct LogSink(Arc<Mutex<Vec<u8>>>);

impl LogSink {
    /// Return an empty sink.
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Vec::new())))
    }

    /// Return every raw byte of the captured log.
    fn bytes(&self) -> Vec<u8> {
        self.0
            .lock()
            .unwrap_or_else(|held| held.into_inner())
            .clone()
    }

    /// Return the whole captured log as one text.
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes()).into_owned()
    }
}

impl Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut out = self.0.lock().unwrap_or_else(|held| held.into_inner());
        out.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The answer of the gate to one opened stream.
#[derive(Debug)]
struct Answer {
    /// The first data frame of the Target, when one arrived.
    ack: Option<StreamMsg>,
    /// Whether the Target closed the stream.
    closed: bool,
}

impl Answer {
    /// The refusal code of the answer, or nothing.
    fn code(&self) -> Option<String> {
        match &self.ack {
            Some(StreamMsg::StreamAck { ok: false, code }) => code.clone(),
            _ => None,
        }
    }

    /// Whether the answer admits the stream.
    fn admits(&self) -> bool {
        matches!(self.ack, Some(StreamMsg::StreamAck { ok: true, .. }))
    }
}

/// The Controller end of one linked session.
///
/// The test drives this end. It opens streams and reads the answers of
/// the gate.
struct Controller {
    /// The TLS stream of the Controller.
    stream: client::TlsStream<tokio::io::DuplexStream>,
    /// The session record with the mux of this end.
    session: Session,
}

impl Controller {
    /// Open one stream with the given purpose and return its ID.
    async fn open(&mut self, purpose: &str) -> u32 {
        let stream_id = self
            .session
            .mux_mut()
            .open_stream()
            .expect("the stream must open");
        let frame = self
            .session
            .mux()
            .build_open_stream(stream_id, purpose)
            .expect("the open frame must build");
        write_frame(&mut self.stream, &frame)
            .await
            .expect("the open frame must reach the Target");
        stream_id
    }

    /// Read the answer of the gate for one stream.
    ///
    /// The read stops at the close of the stream, or at an answer that
    /// admits it. Every read carries the deadline of the gate.
    async fn answer(&mut self, stream_id: u32) -> Answer {
        let mut answer = Answer {
            ack: None,
            closed: false,
        };
        loop {
            let frame = tokio::time::timeout(ANSWER_DEADLINE, read_frame(&mut self.stream))
                .await
                .expect("the gate must answer inside the deadline")
                .expect("the frame must arrive");
            let event = self
                .session
                .mux_mut()
                .process_frame(&frame)
                .expect("the frame of the Target must be valid");
            match event {
                Some(MuxEvent::Data {
                    stream_id: id,
                    data,
                }) if id == stream_id => {
                    answer.ack = Some(decode_stream_msg(&data).expect("the answer must decode"));
                    if answer.admits() {
                        return answer;
                    }
                }
                Some(MuxEvent::StreamClosed { stream_id: id }) if id == stream_id => {
                    answer.closed = true;
                    return answer;
                }
                other => panic!("unexpected event on stream {stream_id}: {other:?}"),
            }
        }
    }

    /// Read one frame and report whether the stream carried it.
    ///
    /// The call returns `false` when the deadline passes with no frame.
    async fn silent_for(&mut self, wait: Duration) -> bool {
        tokio::time::timeout(wait, read_frame(&mut self.stream))
            .await
            .is_err()
    }
}

/// One Target with a trust record for one Controller.
struct Fixture {
    /// The Service under test.
    daemon: Arc<Daemon>,
    /// The peer that opens the streams.
    peer: Party,
    /// The data directory of the Service.
    _dir: tempfile::TempDir,
}

impl Fixture {
    /// Start a Target that records the given relation for the peer.
    fn start(relation: Relation) -> Self {
        let dir = tempfile::TempDir::new().expect("the data directory must exist");
        let daemon =
            Arc::new(Daemon::start(dir.path().to_path_buf()).expect("the service must start"));
        let peer = Party::new();
        let (control_grant, control_link) = match relation {
            Relation::ControlLink => (None, Some(ControlLink { since: 1000 })),
            Relation::Grant => (
                Some(ControlGrant {
                    controller_id: peer.device_id(),
                    granted_at: 1000,
                    capabilities: Vec::new(),
                }),
                None,
            ),
            Relation::Both => (
                Some(ControlGrant {
                    controller_id: peer.device_id(),
                    granted_at: 1000,
                    capabilities: Vec::new(),
                }),
                Some(ControlLink { since: 1000 }),
            ),
        };
        seed_trust(
            daemon.trust_store(),
            PeerRecord {
                device_id: peer.device_id(),
                public_key_spki: peer.spki.clone(),
                display_name: "controller".to_string(),
                linked_at: 1000,
                last_seen: 1000,
                control_grant,
                control_link,
            },
        );
        Self {
            daemon,
            peer,
            _dir: dir,
        }
    }

    /// The number of streams that the Service gave to a provider.
    ///
    /// The count is the start probe. Every refusal must leave it as it
    /// is.
    fn admitted_streams(&self) -> u64 {
        self.daemon
            .providers()
            .lock()
            .expect("the registry lock must hold")
            .admitted_streams()
    }

    /// The listener configurations of the Target.
    fn configs(&self) -> lptr_secure::ServerConfigs {
        lptr_secure::ServerConfigs::new(
            self.daemon.identity().signer(),
            Arc::new(lptr_daemon::TrustPeerLookup::new(Arc::clone(
                self.daemon.trust_store(),
            ))),
            Arc::new(lptr_daemon::TrustLinkGate::new(Arc::clone(
                self.daemon.link_manager(),
            ))),
        )
        .expect("the listener configurations must build")
    }

    /// Run one handshake of the given intent and return both ends.
    async fn handshake(
        &self,
        kind: lptr_secure::DialKind,
    ) -> (
        tokio_rustls::server::TlsStream<tokio::io::DuplexStream>,
        lptr_secure::HandshakeOutcome,
        client::TlsStream<tokio::io::DuplexStream>,
    ) {
        let (stream, outcome, peer_stream, _) = self.handshake_with_peer_outcome(kind).await;
        (stream, outcome, peer_stream)
    }

    /// Run one handshake and return both ends with the outcome of each.
    async fn handshake_with_peer_outcome(
        &self,
        kind: lptr_secure::DialKind,
    ) -> (
        tokio_rustls::server::TlsStream<tokio::io::DuplexStream>,
        lptr_secure::HandshakeOutcome,
        client::TlsStream<tokio::io::DuplexStream>,
        lptr_secure::HandshakeOutcome,
    ) {
        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        let configs = self.configs();
        let policy = match kind {
            lptr_secure::DialKind::Link => lptr_secure::ClientPolicy::Learn,
            _ => lptr_secure::ClientPolicy::Target(self.daemon.identity().device_id().clone()),
        };
        let config = lptr_secure::client_config(self.peer.signer(), policy)
            .expect("the dialer configuration must build");
        let (local, remote) = tokio::join!(
            lptr_secure::accept(server_io, &configs),
            lptr_secure::connect(client_io, config, kind),
        );
        let (stream, outcome) = local.expect("the listener must admit the peer");
        let (peer_stream, peer_outcome) = remote.expect("the dial must complete");
        (stream, outcome, peer_stream, peer_outcome)
    }

    /// Run one linked handshake and hand the session to the Service.
    ///
    /// The Service runs its session task with the stream gate. The
    /// returned end belongs to the Controller.
    async fn linked_controller(&self) -> Controller {
        self.linked_session().await.0
    }

    /// Run one linked handshake and return both ends of the Session.
    ///
    /// The second value is the request of the Session at the Service.
    async fn linked_session(&self) -> (Controller, SessionRequest) {
        let (stream, outcome, peer_stream) = self.handshake(lptr_secure::DialKind::Linked).await;
        assert_eq!(
            outcome.mode(),
            SessionMode::Linked,
            "the linked dial must give a linked session"
        );
        let session = Session::new(outcome.peer_device_id().clone(), outcome.mode(), false);
        let request = self
            .daemon
            .admit_session(stream, outcome, session)
            .await
            .expect("the Service must admit the session");
        let controller = Controller {
            stream: peer_stream,
            // The Controller dialed, so it is the initiator of the mux.
            session: Session::new(
                self.daemon.identity().device_id().clone(),
                SessionMode::Linked,
                true,
            ),
        };
        (controller, request)
    }
}

// ---------------------------------------------------------------------------
// Test cases
// ---------------------------------------------------------------------------

/// A capability stream from a Point without a grant is refused.
///
/// The Target controls the peer, and the peer holds no grant on the
/// Target. The first stream meets an empty registry. The grant check
/// runs first, so the code is `no_grant`. The peer learns nothing
/// about the provider set. The second stream meets the registered
/// terminal provider and gets the same code. The Target closes both
/// streams and starts no process.
///
/// Falsification: read the provider before the grant in the gate. The
/// first code then reads `no_provider` and the test goes RED.
#[tokio::test]
async fn terminal_stream_without_grant_gets_no_grant() {
    let fixture = Fixture::start(Relation::ControlLink);

    let mut controller = fixture.linked_controller().await;
    let stream_id = controller.open("terminal").await;
    let answer = controller.answer(stream_id).await;
    assert_eq!(
        answer.code().as_deref(),
        Some(lptr_ipc::ERR_NO_GRANT),
        "the grant check runs before the provider check: {answer:?}"
    );
    assert!(answer.closed, "the Target must close the refused stream");
    assert_eq!(
        fixture.admitted_streams(),
        0,
        "a refused stream starts no work"
    );

    fixture
        .daemon
        .providers()
        .lock()
        .expect("the registry lock must hold")
        .register(Arc::new(StubProvider(Capability::Terminal)));

    let stream_id = controller.open("terminal").await;
    let answer = controller.answer(stream_id).await;

    assert_eq!(
        answer.code().as_deref(),
        Some(lptr_ipc::ERR_NO_GRANT),
        "a peer without a grant gets the grant refusal: {answer:?}"
    );
    assert!(!answer.admits(), "the refusal must not admit the stream");
    assert!(answer.closed, "the Target must close the refused stream");
    assert_eq!(
        fixture.admitted_streams(),
        0,
        "a refused stream starts no work, with a provider registered too"
    );
    assert_eq!(
        fixture.daemon.process_count(&fixture.peer.device_id()),
        0,
        "the refusal must start no process"
    );
    assert!(
        fixture
            .daemon
            .trust_store()
            .lock()
            .expect("the trust store lock must hold")
            .grant_for(&fixture.peer.device_id())
            .is_none(),
        "the refusal must write no grant"
    );
}

/// A granted Point passes the grant check of the gate.
///
/// With an empty registry the answer names the missing provider. With
/// the terminal provider registered the answer admits the stream and
/// the Target keeps it open.
///
/// Falsification: refuse every stream with `no_grant`. The second
/// answer then holds no admission and the test goes RED.
#[tokio::test]
async fn granted_terminal_stream_passes_grant_check() {
    let fixture = Fixture::start(Relation::Grant);

    let mut controller = fixture.linked_controller().await;
    let stream_id = controller.open("terminal").await;
    let answer = controller.answer(stream_id).await;
    assert_eq!(
        answer.code().as_deref(),
        Some(lptr_ipc::ERR_NO_PROVIDER),
        "an empty registry answers the provider refusal: {answer:?}"
    );
    assert!(answer.closed, "the Target must close the refused stream");
    assert_eq!(
        fixture.admitted_streams(),
        0,
        "a refused stream starts no work"
    );

    fixture
        .daemon
        .providers()
        .lock()
        .expect("the registry lock must hold")
        .register(Arc::new(StubProvider(Capability::Terminal)));

    let stream_id = controller.open("terminal").await;
    let answer = controller.answer(stream_id).await;
    assert!(
        answer.admits(),
        "a granted peer with a provider passes the gate: {answer:?}"
    );
    assert!(!answer.closed, "the admitted stream stays open");
    assert_eq!(
        fixture.admitted_streams(),
        1,
        "the admitted stream starts the work of its provider"
    );
    assert!(
        controller.silent_for(Duration::from_millis(200)).await,
        "the Target sends nothing more on an admitted stream"
    );
}

/// Every capability without a provider names that capability.
///
/// The peer holds a grant, and the registry is empty. Each of the six
/// purposes gets the provider refusal, and the line of the CLI names
/// that capability.
///
/// Falsification: answer every purpose with the terminal capability.
/// The name of the refusal then stays `terminal` and the test goes RED.
#[tokio::test]
async fn terminal_stream_with_grant_gets_no_provider() {
    let fixture = Fixture::start(Relation::Grant);
    let mut controller = fixture.linked_controller().await;

    for purpose in CAPABILITY_PURPOSES {
        let stream_id = controller.open(purpose).await;
        let answer = controller.answer(stream_id).await;
        assert_eq!(
            answer.code().as_deref(),
            Some(lptr_ipc::ERR_NO_PROVIDER),
            "the purpose {purpose} meets the empty registry: {answer:?}"
        );
        assert!(answer.closed, "the Target must close the refused stream");
        assert_eq!(
            fixture.admitted_streams(),
            0,
            "the purpose {purpose} starts no work"
        );

        // The name of the capability reaches the user through the
        // catalog argument of the refusal line.
        let capability = Capability::from_wire(purpose).expect("the purpose names a capability");
        assert_eq!(
            capability.as_wire(),
            purpose,
            "the refusal names the asked capability"
        );
        let message = lptr_daemon::AuthzError::NoProvider(capability).to_string();
        assert!(
            message.contains(purpose),
            "the refusal must name {purpose}: {message}"
        );
        assert!(
            !message.contains("grant"),
            "the provider refusal must not name the grant: {message}"
        );
    }
}

/// A purpose outside the table closes the stream and keeps the session.
///
/// The gate sends no answer for such a stream. The linked session
/// stays open, and the next stream with a known purpose gets its
/// answer.
///
/// Falsification: answer an unknown purpose with `no_grant`. The first
/// assertion then reads an answer and the test goes RED.
#[tokio::test]
async fn unknown_purpose_closes_stream() {
    let fixture = Fixture::start(Relation::Grant);
    let mut controller = fixture.linked_controller().await;

    let stream_id = controller.open("shell").await;
    let answer = controller.answer(stream_id).await;
    assert!(
        answer.ack.is_none(),
        "an unknown purpose gets no answer: {answer:?}"
    );
    assert!(answer.closed, "the Target must close the stream");
    assert_eq!(
        fixture.admitted_streams(),
        0,
        "an unknown purpose starts no work"
    );

    // The session stays open: the next stream gets its answer.
    let stream_id = controller.open("terminal").await;
    let answer = controller.answer(stream_id).await;
    assert_eq!(
        answer.code().as_deref(),
        Some(lptr_ipc::ERR_NO_PROVIDER),
        "the session must stay open after the violation: {answer:?}"
    );
}

/// A purpose that names another Point reaches no grant of that Point.
///
/// The Target holds a grant for one Point and no grant for the peer.
/// The peer opens a stream whose purpose carries the Device ID of the
/// granted Point. The gate matches the purpose exactly and judges the
/// peer by the identity of the handshake, so the stream closes. The
/// reverse grant stream follows the same rule, and the record of the
/// named Point keeps its markers.
///
/// Falsification: read a Device ID out of the purpose and authorize
/// that Point. The stream then gets an answer and the test goes RED.
#[tokio::test]
async fn purpose_cannot_claim_another_point() {
    let fixture = Fixture::start(Relation::ControlLink);
    let granted = Party::new();
    seed_trust(
        fixture.daemon.trust_store(),
        PeerRecord {
            device_id: granted.device_id(),
            public_key_spki: granted.spki.clone(),
            display_name: "controller".to_string(),
            linked_at: 1000,
            last_seen: 1000,
            control_grant: Some(ControlGrant {
                controller_id: granted.device_id(),
                granted_at: 1000,
                capabilities: Vec::new(),
            }),
            control_link: None,
        },
    );
    fixture
        .daemon
        .providers()
        .lock()
        .expect("the registry lock must hold")
        .register(Arc::new(StubProvider(Capability::Terminal)));

    let mut controller = fixture.linked_controller().await;
    let claim = format!("terminal@{}", granted.device_id().full());
    let stream_id = controller.open(&claim).await;
    let answer = controller.answer(stream_id).await;

    assert!(
        answer.ack.is_none(),
        "a purpose that claims a Point gets no answer: {answer:?}"
    );
    assert!(answer.closed, "the Target must close the stream");
    assert_eq!(
        fixture.admitted_streams(),
        0,
        "a purpose that claims a Point starts no work"
    );

    // The reverse grant stream reads no Device ID either.
    let claim = format!("grant@{}", granted.device_id().full());
    let stream_id = controller.open(&claim).await;
    let answer = controller.answer(stream_id).await;
    assert!(
        answer.ack.is_none(),
        "a grant stream that claims a Point gets no answer: {answer:?}"
    );
    assert!(answer.closed, "the Target must close the stream");
    let store = fixture
        .daemon
        .trust_store()
        .lock()
        .expect("the trust store lock must hold");
    let record = store
        .get(&granted.device_id())
        .expect("the record of the named Point must stay");
    assert!(
        record.control_link.is_none(),
        "the claim must write no marker on the named Point"
    );
    assert!(
        store
            .get(&fixture.peer.device_id())
            .is_some_and(|record| record.control_link.is_some() && record.control_grant.is_none()),
        "the record of the peer must stay as it was"
    );
}

/// A link-only session never reaches the stream gate.
///
/// The Service admits no link-only session into the session task, so
/// no capability stream runs on one. The link flow of such a session
/// carries the link purpose only. Every other purpose ends the stream
/// without a request.
///
/// Falsification: admit a link-only session in `admit_session`. The
/// first assertion then reads a session request and goes RED.
#[tokio::test]
async fn link_only_session_allows_link_only() {
    let fixture = Fixture::start(Relation::ControlLink);

    let (stream, outcome, _peer_stream) = fixture.handshake(lptr_secure::DialKind::Link).await;
    assert_eq!(
        outcome.mode(),
        SessionMode::LinkOnly,
        "the link dial must give a link-only session"
    );
    let session = Session::new(outcome.peer_device_id().clone(), outcome.mode(), false);
    let admission = fixture.daemon.admit_session(stream, outcome, session).await;
    assert!(
        matches!(admission, Err(lptr_daemon::AdmissionError::WrongMode)),
        "a link-only session must never run the session task: {admission:?}"
    );

    // The link flow of a link-only session admits the link purpose
    // only. A capability purpose ends the flow with no request.
    let (stream, outcome, mut peer_stream) = fixture.handshake(lptr_secure::DialKind::Link).await;
    let mut peer_session = Session::new(
        fixture.daemon.identity().device_id().clone(),
        SessionMode::LinkOnly,
        true,
    );
    let stream_id = peer_session
        .mux_mut()
        .open_stream()
        .expect("the stream must open");
    let frame = peer_session
        .mux()
        .build_open_stream(stream_id, "terminal")
        .expect("the open frame must build");
    write_frame(&mut peer_stream, &frame)
        .await
        .expect("the open frame must reach the Target");

    // The Service owns the stream through this call. It closes the
    // stream when the flow ends, so the test drops nothing.
    let end = tokio::time::timeout(
        ANSWER_DEADLINE,
        fixture.daemon.serve_link_only(stream, outcome, None),
    )
    .await
    .expect("the flow must end inside the deadline");
    let LinkOnlyEnd::Failed(error) = end else {
        panic!("a capability purpose on a link-only session is a violation: {end:?}");
    };
    let detail = error.to_string();
    assert!(
        detail.contains("terminal") && detail.contains("link"),
        "the responder must name the purpose that it expects: {detail}"
    );
    assert!(
        fixture
            .daemon
            .link_manager()
            .lock()
            .expect("the link manager lock must hold")
            .inbound_requests()
            .is_empty(),
        "a capability purpose creates no link request"
    );
    assert!(
        fixture
            .daemon
            .trust_store()
            .lock()
            .expect("the trust store lock must hold")
            .grant_for(&fixture.peer.device_id())
            .is_none(),
        "the violation must write no grant"
    );

    // The peer read no answer on that stream. The Service closed the
    // connection, so the read of the peer ends the stream.
    let read = tokio::time::timeout(ANSWER_DEADLINE, read_frame(&mut peer_stream))
        .await
        .expect("the end must arrive inside the deadline");
    match read {
        Err(lptr_secure::SecureError::Io { ref source, .. })
            if source.kind() == std::io::ErrorKind::UnexpectedEof => {}
        other => panic!(
            "the close of the Service must end the stream of the peer: {:?}",
            other.map(|frame| frame.len())
        ),
    }
}

/// One refusal writes one debug line, and the line holds no body.
///
/// The line names the short ID of the peer, the purpose, and the code.
/// The bytes of the request frame reach no log line, in the raw form
/// and in the hexadecimal form.
///
/// Falsification: log the frame of the open message in the refusal
/// line. The body assertions then go RED.
#[tokio::test]
async fn refusal_logs_one_line_without_body() {
    let sink = LogSink::new();
    let writer = sink.clone();
    let guard = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("debug"))
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .finish()
        .set_default();

    let fixture = Fixture::start(Relation::ControlLink);
    let mut controller = fixture.linked_controller().await;
    let open_frame = controller
        .session
        .mux()
        .build_open_stream(1, "terminal")
        .expect("the open frame must build");
    let stream_id = controller.open("terminal").await;
    let answer = controller.answer(stream_id).await;
    assert_eq!(
        answer.code().as_deref(),
        Some(lptr_ipc::ERR_NO_GRANT),
        "the case needs the refusal: {answer:?}"
    );

    drop(guard);
    let log = sink.text();
    let refusals: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("link refused"))
        .collect();
    assert_eq!(refusals.len(), 1, "one refusal writes one line: {log}");
    let line = refusals[0];
    let short = fixture.peer.device_id().short();
    assert!(line.contains(&short), "the line must name the peer: {line}");
    assert!(
        line.contains("purpose=terminal"),
        "the line must name the purpose: {line}"
    );
    assert!(
        line.contains(lptr_ipc::ERR_NO_GRANT),
        "the line must name the code: {line}"
    );
    assert!(
        !line.contains(&fixture.peer.device_id().full()),
        "the line must carry the short ID only: {line}"
    );

    // No form of the request reaches the log. The scan reads the whole
    // frame and the CBOR body of it. Each one goes in the raw, the
    // hexadecimal, the debug, and the text form.
    let body = &open_frame[lptr_proto::INNER_HEADER_LEN..];
    assert!(
        !body.is_empty(),
        "the open message must carry a body: {open_frame:?}"
    );
    let bytes = sink.bytes();
    for (name, part) in [("frame", open_frame.as_slice()), ("body", body)] {
        assert!(
            !bytes.windows(part.len()).any(|window| window == part),
            "the log must hold no raw {name} of the request"
        );
        let hex: String = part.iter().map(|byte| format!("{byte:02x}")).collect();
        assert!(
            !log.contains(&hex),
            "the log must hold no hexadecimal {name} of the request"
        );
        assert!(
            !log.contains(&format!("{part:?}")),
            "the log must hold no debug {name} of the request"
        );
        let text = String::from_utf8_lossy(part).into_owned();
        assert!(
            !log.contains(&text),
            "the log must hold no text {name} of the request"
        );
    }
    // The purpose reaches the line once, as the field of the refusal.
    // A second copy would come from the body.
    assert_eq!(
        line.matches("terminal").count(),
        1,
        "the purpose must reach the line once: {line}"
    );
    assert_eq!(
        line.matches("purpose").count(),
        1,
        "the field name must reach the line once: {line}"
    );
}

/// The grant check stays under one millisecond at the 99th percentile.
///
/// The store holds 200 records. The measured path is the longest one.
/// The peer holds a grant, so the check reads the grant first and the
/// provider registry second.
///
/// Falsification: read the whole record set on every call. The 99th
/// percentile then grows with the store and the test goes RED.
#[tokio::test]
async fn authorize_under_one_millisecond() {
    let dir = tempfile::TempDir::new().expect("the data directory must exist");
    let daemon = Daemon::start(dir.path().to_path_buf()).expect("the service must start");

    let peer = Party::new();
    let mut records = Vec::new();
    for index in 0..200u32 {
        let other = Party::new();
        records.push(PeerRecord {
            device_id: other.device_id(),
            public_key_spki: other.spki.clone(),
            display_name: format!("point-{index}"),
            linked_at: 1000,
            last_seen: 1000,
            control_grant: None,
            control_link: Some(ControlLink { since: 1000 }),
        });
    }
    records.push(PeerRecord {
        device_id: peer.device_id(),
        public_key_spki: peer.spki.clone(),
        display_name: "controller".to_string(),
        linked_at: 1000,
        last_seen: 1000,
        control_grant: Some(ControlGrant {
            controller_id: peer.device_id(),
            granted_at: 1000,
            capabilities: Vec::new(),
        }),
        control_link: None,
    });
    {
        let mut store = daemon
            .trust_store()
            .lock()
            .expect("the trust store lock must hold");
        for record in records {
            store.insert(record).expect("the record must save");
        }
        assert_eq!(store.len(), 201, "the store holds the loaded set");
    }

    let calls = 10_000;
    let mut samples = Vec::with_capacity(calls);
    for _ in 0..calls {
        let start = std::time::Instant::now();
        let answer = daemon.authorize(&peer.device_id(), Capability::Terminal);
        samples.push(start.elapsed());
        assert!(answer.is_err(), "this feature registers no provider");
    }
    samples.sort_unstable();
    let p99 = samples[calls * 99 / 100];
    println!("authorize p99: {} us", p99.as_micros());
    assert!(
        p99 < Duration::from_millis(1),
        "the check must stay under one millisecond: {p99:?}"
    );
}

/// A session without a gate serves no stream.
///
/// The test entry point of the session loop builds a session that no
/// Service admitted. Such a session holds no trust store, so it closes
/// every stream that the peer opens.
///
/// Falsification: admit a stream when the session holds no gate. The
/// answer assertion then reads an answer and goes RED.
#[tokio::test]
async fn session_without_a_gate_closes_every_stream() {
    let fixture = Fixture::start(Relation::Grant);
    let (stream, outcome, peer_stream) = fixture.handshake(lptr_secure::DialKind::Linked).await;
    let peer_id = outcome.peer_device_id().clone();
    let session = Session::new(peer_id.clone(), outcome.mode(), false);
    let session_id = session.id();
    let established = session.established_at();
    let sessions = Arc::new(Mutex::new(lptr_secure::session::SessionTable::new(
        fixture.daemon.identity().device_id().clone(),
    )));
    sessions
        .lock()
        .expect("the table lock must hold")
        .insert(session);
    let channels = Arc::new(Mutex::new(std::collections::HashMap::new()));
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    channels
        .lock()
        .expect("the channel lock must hold")
        .insert(peer_id.clone(), sender);
    tokio::spawn(run_session(
        stream,
        peer_id,
        (session_id, established),
        Arc::clone(&sessions),
        Arc::clone(&channels),
        receiver,
    ));

    let mut controller = Controller {
        stream: peer_stream,
        session: Session::new(
            fixture.daemon.identity().device_id().clone(),
            SessionMode::Linked,
            true,
        ),
    };
    let stream_id = controller.open("terminal").await;
    let answer = controller.answer(stream_id).await;
    assert!(
        answer.ack.is_none(),
        "a session without a gate answers nothing: {answer:?}"
    );
    assert!(answer.closed, "the stream must close");
}

/// Revoke the grant of the peer through the router of the Target.
///
/// The call returns the result of the command.
async fn revoke(fixture: &Fixture) -> lptr_ipc::GrantRevokeResult {
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: fixture.peer.device_id().full(),
    })
    .expect("the params must encode");
    let reply =
        lptr_daemon::router::route(&fixture.daemon, lptr_ipc::CMD_GRANT_REVOKE, &params).await;
    match reply {
        lptr_ipc::ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        } => lptr_ipc::decode_body(&body).expect("the result must decode"),
        other => panic!("grant revoke must answer with a result: {other:?}"),
    }
}

/// A revoked Point that opens a terminal stream gets `no_grant`.
///
/// The peer holds a grant, and the Target also controls the peer. The
/// first terminal stream passes the gate. `grant revoke` then closes
/// the Session within five seconds and counts it. The record keeps its
/// control-link marker, so the next linked dial passes the handshake.
/// Its terminal stream meets the refusal, and no work starts.
///
/// Falsification: keep the grant in `revoke_grant_by_prefix` of
/// `lptr-daemon/src/session_lifecycle.rs`. The second stream then passes
/// the gate and the case goes RED.
#[tokio::test]
async fn revoked_point_terminal_stream_gets_no_grant() {
    let fixture = Fixture::start(Relation::Both);
    fixture
        .daemon
        .providers()
        .lock()
        .expect("the registry lock must hold")
        .register(Arc::new(StubProvider(Capability::Terminal)));

    let mut controller = fixture.linked_controller().await;
    let stream_id = controller.open("terminal").await;
    assert!(
        controller.answer(stream_id).await.admits(),
        "a granted peer passes the gate before the revoke"
    );

    let started = std::time::Instant::now();
    let revoked = revoke(&fixture).await;
    assert_eq!(revoked.sessions_closed, 1, "the open Session must close");
    assert_eq!(
        revoked.processes_ended, 0,
        "the process hook ends no process"
    );
    let closed = tokio::time::timeout(ANSWER_DEADLINE, read_frame(&mut controller.stream))
        .await
        .expect("the Session must end inside the deadline");
    assert!(
        closed.is_err(),
        "the Target must close the connection of the revoked Session"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the revoke must close the Session within five seconds"
    );

    let record = fixture
        .daemon
        .trust_store()
        .lock()
        .expect("the trust store lock must hold")
        .get(&fixture.peer.device_id())
        .cloned()
        .expect("the record must stay with its control-link marker");
    assert!(record.control_grant.is_none(), "the grant must go");
    assert!(
        record.control_link.is_some(),
        "the control-link marker must stay"
    );

    let mut controller = fixture.linked_controller().await;
    let stream_id = controller.open("terminal").await;
    let answer = controller.answer(stream_id).await;
    assert_eq!(
        answer.code().as_deref(),
        Some(lptr_ipc::ERR_NO_GRANT),
        "the revoked peer must meet the grant refusal: {answer:?}"
    );
    assert!(answer.closed, "the Target must close the refused stream");
    assert_eq!(
        fixture.admitted_streams(),
        1,
        "the refused stream starts no work"
    );
}

/// A revoked Point without a link is refused at the handshake.
///
/// The peer holds a grant and nothing else. `grant revoke` removes the
/// grant, and the record goes with its last marker. The next linked
/// dial of the peer then meets an unknown key, and the listener refuses
/// it before any stream.
///
/// Falsification: keep a record without a marker in
/// `TrustStore::insert` of `lptr-trust/src/store.rs`. The listener then
/// admits the dial and the case goes RED.
#[tokio::test]
async fn revoked_point_without_a_link_is_refused_at_the_handshake() {
    let fixture = Fixture::start(Relation::Grant);

    let revoked = revoke(&fixture).await;
    assert_eq!(revoked.sessions_closed, 0, "no Session was open");
    assert!(
        fixture
            .daemon
            .trust_store()
            .lock()
            .expect("the trust store lock must hold")
            .get(&fixture.peer.device_id())
            .is_none(),
        "the record must go with its last marker"
    );

    let (client_io, server_io) = duplex(DUPLEX_SIZE);
    let configs = fixture.configs();
    let config = lptr_secure::client_config(
        fixture.peer.signer(),
        lptr_secure::ClientPolicy::Target(fixture.daemon.identity().device_id().clone()),
    )
    .expect("the dialer configuration must build");
    let (local, _remote) = tokio::join!(
        lptr_secure::accept(server_io, &configs),
        lptr_secure::connect(client_io, config, lptr_secure::DialKind::Linked),
    );
    assert!(
        local.is_err(),
        "the listener must refuse the linked dial of the revoked peer"
    );
}

/// Wait until `ready` answers true, or until the bound passes.
async fn wait_until(bound: Duration, ready: impl Fn() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + bound;
    while tokio::time::Instant::now() < deadline {
        if ready() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    ready()
}

/// `grant revoke` ends a candidate that waits behind a held admission
/// slot.
///
/// The peer holds a grant, and the Target also controls the peer. One
/// linked Session is open. The test holds the admission slot of the
/// peer. A second linked candidate of the peer waits for that slot.
/// The test also holds the end of the Session task for a moment after
/// the Session loop released its stream.
///
/// The revoke must not wait for the slot. It ends the Session and the
/// candidate within five seconds, and both connections close. The count
/// holds both, and it follows the end of each owner.
///
/// Falsification: count the captured connections in
/// `revoke_grant_by_prefix` of `lptr-daemon/src/session_lifecycle.rs`
/// without the wait for their ends. The revoke then returns before the
/// Session task ends, and the task assertion goes RED.
#[tokio::test]
async fn revoke_ends_a_candidate_behind_a_held_admission_slot() {
    let fixture = Fixture::start(Relation::Both);
    let peer = fixture.peer.device_id();
    let (mut controller, request) = fixture.linked_session().await;
    let completion = request
        .hold_completion_for_test()
        .expect("the completion hold must arm");

    let slot = fixture
        .daemon
        .hold_admission_for_test(peer.clone())
        .await
        .expect("the admission slot must lock");
    let references = |daemon: &Daemon| {
        daemon
            .admission_slot_reference_count_for_test(&peer)
            .ok()
            .flatten()
    };
    let held = references(&fixture.daemon).expect("the held slot must exist");
    let (stream, outcome, mut waiting_peer) =
        fixture.handshake(lptr_secure::DialKind::Linked).await;
    let session = Session::new(outcome.peer_device_id().clone(), outcome.mode(), false);
    let daemon = Arc::clone(&fixture.daemon);
    let candidate = tokio::spawn(async move {
        daemon
            .admit_session(stream, outcome, session)
            .await
            .map(|admitted| admitted.id())
    });
    assert!(
        wait_until(STATE_WAIT, || references(&fixture.daemon) == Some(held + 1)).await,
        "the candidate must wait for the held slot"
    );

    // The Session task ends a moment after its loop released the stream.
    let release = tokio::spawn(async move {
        completion.reached().await;
        tokio::time::sleep(COMPLETION_DELAY).await;
        completion.release();
    });

    let started = std::time::Instant::now();
    let revoked = revoke(&fixture).await;
    let elapsed = started.elapsed();
    let task_ended = request.task_is_finished();
    let candidate_ended = candidate.is_finished();

    assert_eq!(
        revoked.sessions_closed, 2,
        "the count must hold the Session and the waiting candidate"
    );
    assert!(
        task_ended,
        "the count must follow the end of the Session task"
    );
    assert!(
        candidate_ended,
        "the count must follow the end of the waiting candidate"
    );
    assert!(
        elapsed < REVOKE_BOUND,
        "the revoke must end within {REVOKE_BOUND:?}: {elapsed:?}"
    );
    let admitted = candidate.await.expect("the candidate task must not panic");
    assert!(
        matches!(admitted, Err(AdmissionError::TrustChanged)),
        "the revoke must refuse the waiting candidate: {admitted:?}"
    );
    let closed = tokio::time::timeout(ANSWER_DEADLINE, read_frame(&mut controller.stream))
        .await
        .expect("the Session must end inside the deadline");
    assert!(
        closed.is_err(),
        "the Target must close the connection of the Session"
    );
    let closed = tokio::time::timeout(ANSWER_DEADLINE, read_frame(&mut waiting_peer))
        .await
        .expect("the candidate must end inside the deadline");
    assert!(
        closed.is_err(),
        "the Target must close the connection of the waiting candidate"
    );

    // The test held the slot for the whole revoke.
    drop(slot);
    release.await.expect("the release task must not panic");
}

/// Build the link manager of the peer over its own data directory.
fn peer_link_manager(
    peer: &Party,
    dir: &std::path::Path,
) -> Arc<Mutex<lptr_trust::link::LinkManager>> {
    let store = lptr_trust::store::TrustStore::load(dir.to_path_buf())
        .expect("the trust store of the peer must load");
    let counter = lptr_trust::store::FailureCounter::load(dir.to_path_buf());
    Arc::new(Mutex::new(lptr_trust::link::LinkManager::new(
        peer.device_id(),
        Arc::new(Mutex::new(store)),
        Arc::new(Mutex::new(counter)),
    )))
}

/// `grant revoke` ends an active link-only Session of the Point.
///
/// The peer holds a grant and nothing else. It opens a link-only
/// connection and offers control of itself. The request of that flow
/// waits in its pending window. The revoke removes the grant and the
/// record. It must also end the link-only Session: a flow that runs on
/// could still write a marker for the peer.
///
/// The flow ends with the closed state within five seconds. The count
/// holds the Session and follows the end of the flow. The offer of the
/// peer reads the close and links nothing. The request leaves the link
/// manager, and no record of the peer stays.
///
/// Falsification: register the flow under the Device ID of the Target
/// in `serve_link_only` of `lptr-daemon/src/lib.rs`. The revoke then
/// captures no link-only Session, and the count assertion goes RED.
#[tokio::test]
async fn revoke_ends_an_active_link_only_session() {
    let fixture = Fixture::start(Relation::Grant);
    let peer = fixture.peer.device_id();
    let target = fixture.daemon.identity().device_id().clone();
    let (stream, outcome, mut peer_stream, peer_outcome) = fixture
        .handshake_with_peer_outcome(lptr_secure::DialKind::Link)
        .await;
    assert_eq!(
        outcome.mode(),
        SessionMode::LinkOnly,
        "the link dial must give a link-only session"
    );
    let daemon = Arc::clone(&fixture.daemon);
    let flow = tokio::spawn(async move { daemon.serve_link_only(stream, outcome, None).await });

    // The peer offers control of itself. The request then waits for the
    // person at the Target. The cancel sender stays open: a dropped
    // sender cancels the offer.
    let peer_dir = tempfile::TempDir::new().expect("the data directory of the peer must exist");
    let peer_manager = peer_link_manager(&fixture.peer, peer_dir.path());
    let (_cancel, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let offer = tokio::spawn(async move {
        lptr_trust::wire::run_initiator(
            &mut peer_stream,
            peer_outcome,
            &target,
            "controller",
            lptr_trust::link::LinkKind::Grant,
            &peer_manager,
            cancel_rx,
            |_| {},
            |_, _| {},
        )
        .await
        .map(|result| result.linked)
    });
    let pending = |daemon: &Daemon| {
        daemon
            .link_manager()
            .lock()
            .map(|manager| manager.inbound_requests().len())
            .unwrap_or(0)
    };
    assert!(
        wait_until(STATE_WAIT, || pending(&fixture.daemon) == 1).await,
        "the offer of the peer must wait in its pending window"
    );

    let started = std::time::Instant::now();
    let revoked = revoke(&fixture).await;
    let elapsed = started.elapsed();
    let flow_ended = flow.is_finished();

    assert_eq!(
        revoked.sessions_closed, 1,
        "the count must hold the link-only Session"
    );
    assert!(
        flow_ended,
        "the count must follow the end of the link-only flow"
    );
    assert!(
        elapsed < REVOKE_BOUND,
        "the revoke must end within {REVOKE_BOUND:?}: {elapsed:?}"
    );
    let end = flow.await.expect("the flow task must not panic");
    assert!(
        matches!(end, LinkOnlyEnd::Closed),
        "the revoke must close the link-only flow: {end:?}"
    );
    let linked = tokio::time::timeout(ANSWER_DEADLINE, offer)
        .await
        .expect("the offer must read the close inside the deadline")
        .expect("the offer task must not panic");
    assert!(
        !matches!(linked, Ok(true)),
        "the closed flow must link nothing: {linked:?}"
    );
    assert_eq!(
        pending(&fixture.daemon),
        0,
        "the closed flow must leave no request in the link manager"
    );
    assert!(
        fixture
            .daemon
            .trust_store()
            .lock()
            .expect("the trust store lock must hold")
            .get(&peer)
            .is_none(),
        "no record of the peer may stay after the revoke"
    );
}
