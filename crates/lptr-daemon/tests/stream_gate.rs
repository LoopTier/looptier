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
use lptr_identity::DeviceId;
use lptr_secure::SessionMode;
use lptr_secure::mux::MuxEvent;
use lptr_secure::session::{Session, read_frame, write_frame};
use lptr_trust::link::LinkKind;
use lptr_trust::store::{ControlGrant, ControlLink, PeerRecord};
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::duplex;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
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

/// The time that a case gives a change that must not come.
///
/// A revoke that changes the store or cancels a connection shows it
/// well inside this time.
const SETTLE_WAIT: Duration = Duration::from_millis(500);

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
            .open_stream(purpose)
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

    /// Open one stream and read its answer up to the end of the Session.
    ///
    /// The Target can close the connection before any answer. A failed
    /// write or read then gives an answer with no acknowledgment, marked
    /// as closed. Every read carries the deadline of the gate.
    async fn open_until_end(&mut self, purpose: &str) -> Answer {
        let stream_id = self
            .session
            .mux_mut()
            .open_stream(purpose)
            .expect("the stream must open");
        let frame = self
            .session
            .mux()
            .build_open_stream(stream_id, purpose)
            .expect("the open frame must build");
        let mut answer = Answer {
            ack: None,
            closed: false,
        };
        if write_frame(&mut self.stream, &frame).await.is_err() {
            answer.closed = true;
            return answer;
        }
        loop {
            let read = tokio::time::timeout(ANSWER_DEADLINE, read_frame(&mut self.stream))
                .await
                .expect("the Target must answer or close inside the deadline");
            let Ok(frame) = read else {
                answer.closed = true;
                return answer;
            };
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
                // A probe or a credit of the Target is no answer.
                _ => {}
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
        self.linked_session_dialed_by(false).await
    }

    /// Run one linked handshake, with the dialer of the Session record.
    ///
    /// The tie-break and the stream IDs read the dialer of each record.
    /// With `service_dialed`, the Service record names the Service as
    /// the dialer, and the Controller record names the peer.
    async fn linked_session_dialed_by(&self, service_dialed: bool) -> (Controller, SessionRequest) {
        let (stream, outcome, peer_stream) = self.handshake(lptr_secure::DialKind::Linked).await;
        assert_eq!(
            outcome.mode(),
            SessionMode::Linked,
            "the linked dial must give a linked session"
        );
        let session = Session::new(
            outcome.peer_device_id().clone(),
            outcome.mode(),
            service_dialed,
        );
        let request = self
            .daemon
            .admit_session(stream, outcome, session)
            .await
            .expect("the Service must admit the session");
        let controller = Controller {
            stream: peer_stream,
            // The other end of the record is the initiator of the mux.
            session: Session::new(
                self.daemon.identity().device_id().clone(),
                SessionMode::Linked,
                !service_dialed,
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

/// A linked Point with no grant opens a path stream, and the gate
/// admits it. A terminal stream of the same Point gets `no_grant`. The
/// path stream carries no credit at either end, and it starts no work of
/// a provider.
///
/// Falsification: take `path` out of the purposes with no credit in
/// `lptr-secure/src/mux.rs`. The credit of the stream then reads the
/// first window, and the test goes RED. Let `admit_path` in
/// `lptr-daemon/src/lib.rs` ask for a grant. The path stream then gets
/// `no_grant`, and the first assertion goes RED.
#[tokio::test]
async fn the_path_purpose_needs_no_grant() {
    use lptr_secure::mux::CreditDirection;

    let fixture = Fixture::start(Relation::ControlLink);
    fixture
        .daemon
        .providers()
        .lock()
        .expect("the registry lock must hold")
        .register(Arc::new(StubProvider(Capability::Terminal)));
    let mut controller = fixture.linked_controller().await;

    let path = controller.open(lptr_proto::PATH_STREAM_PURPOSE).await;
    let answer = controller.answer(path).await;
    assert!(
        answer.admits(),
        "the path stream needs no grant: {answer:?}"
    );
    assert!(!answer.closed, "the admitted path stream stays open");
    assert!(
        controller.session.mux().data_stream_ids().contains(&path),
        "the path stream is open at the Controller"
    );
    for direction in [CreditDirection::Send, CreditDirection::Receive] {
        assert_eq!(
            controller.session.mux().credit_for(path, direction),
            None,
            "the path stream carries no credit at the Controller"
        );
    }
    {
        let table = fixture
            .daemon
            .sessions()
            .lock()
            .expect("the session table lock must hold");
        let session = table
            .get(&fixture.peer.device_id())
            .expect("the Service holds the Session");
        assert!(
            session.mux().data_stream_ids().contains(&path),
            "the path stream is open at the Service"
        );
        for direction in [CreditDirection::Send, CreditDirection::Receive] {
            assert_eq!(
                session.mux().credit_for(path, direction),
                None,
                "the path stream carries no credit at the Service"
            );
        }
    }

    let terminal = controller.open("terminal").await;
    let answer = controller.answer(terminal).await;
    assert_eq!(
        answer.code().as_deref(),
        Some(lptr_ipc::ERR_NO_GRANT),
        "the terminal stream still needs a grant: {answer:?}"
    );
    assert!(answer.closed, "the Target closes the refused stream");
    assert_eq!(
        fixture.admitted_streams(),
        0,
        "the path stream starts no work of a provider"
    );
}

/// A peer cannot open a stream on a Session that drains.
///
/// The peer holds a grant and opens a terminal stream on its first
/// Session. A second Session of the other dialer wins the tie-break, so
/// the first one drains with its stream. The peer then ignores the drain and
/// opens a second stream on the first Session. The gate refuses it with
/// `session_draining`, closes it, and starts no provider. The open
/// stream of the drain stays.
///
/// Falsification: remove the drain check from `handle_open_stream` in
/// the mux. The gate then admits the stream, and the code goes RED.
#[tokio::test]
async fn a_peer_cannot_open_on_a_draining_session() {
    let fixture = Fixture::start(Relation::Grant);
    let peer = fixture.peer.device_id();

    // A drain needs two dialers. The second Session wins the tie-break:
    // the end with the smaller Device ID dials it.
    let service_wins =
        lptr_secure::session::tiebreak_keep_initiator(fixture.daemon.identity().device_id(), &peer);
    let (mut controller, first) = fixture.linked_session_dialed_by(!service_wins).await;
    let open = controller.open("terminal").await;
    assert!(
        controller.answer(open).await.admits(),
        "the first stream opens"
    );
    assert_eq!(fixture.admitted_streams(), 1);

    let (_second_controller, second) = fixture.linked_session_dialed_by(service_wins).await;
    assert_ne!(second.id(), first.id(), "the second Session is active");
    {
        let table = fixture.daemon.sessions().lock().expect("the table lock");
        assert_eq!(table.get(&peer).map(Session::id), Some(second.id()));
        assert!(
            table.is_draining(&peer, first.id()),
            "the first Session drains"
        );
    }

    let late = controller.open("terminal").await;
    let answer = controller.answer(late).await;
    assert_eq!(
        answer.code().as_deref(),
        Some(lptr_ipc::ERR_SESSION_DRAINING),
        "the gate refuses an open on a draining Session: {answer:?}"
    );
    assert!(answer.closed, "the gate closes the refused stream");
    assert_eq!(
        fixture.admitted_streams(),
        1,
        "the refused stream starts no provider"
    );
    let table = fixture.daemon.sessions().lock().expect("the table lock");
    assert!(table.is_draining(&peer, first.id()), "the drain goes on");
    assert_eq!(
        table
            .get_by_id(&peer, first.id())
            .map(|session| session.mux().data_stream_count()),
        Some(1),
        "the open stream of the drain stays"
    );
}

/// A peer open in the window of a replacement gets no admission.
///
/// The peer holds a grant and a first Session with no stream. A second
/// Session of the other dialer wins the tie-break. Admission reads no
/// stream on the first Session, so it replaces that Session at once. A
/// hold stops the admission after its table lock and before its wait for
/// the old task. In that window the peer opens a terminal stream on the
/// first Session. The first Session sends no answer to the open: no
/// admission and no refusal. It ends before any answer, and nothing
/// starts. The peer then opens on the second Session, and the gate
/// admits that stream. The retry of a local open through the command
/// path has its own test in the Session simulation.
///
/// Scope: the case proves that the replaced Session leaves the table
/// before the first await after the stream count. It does not prove that
/// the removal runs under the same lock as the count. The hold sits after
/// the lock scope, so a removal just after that scope also passes.
///
/// Falsification: in `admit_tracked`, skip the invalidation in the lock
/// scope that reads the streams. The old task then admits the open in
/// the window, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_in_the_replacement_window_gets_no_admission() {
    let fixture = Fixture::start(Relation::Grant);
    let peer = fixture.peer.device_id();
    let service_wins =
        lptr_secure::session::tiebreak_keep_initiator(fixture.daemon.identity().device_id(), &peer);
    let (mut controller, first) = fixture.linked_session_dialed_by(!service_wins).await;

    // The second Session wins. Its admission stops in the window.
    let hold = fixture
        .daemon
        .hold_next_replacement_for_test()
        .expect("the hold must arm");
    let (stream, outcome, second_stream) = fixture.handshake(lptr_secure::DialKind::Linked).await;
    let session = Session::new(
        outcome.peer_device_id().clone(),
        outcome.mode(),
        service_wins,
    );
    let second_id = session.id();
    let daemon = Arc::clone(&fixture.daemon);
    let admission =
        tokio::spawn(async move { daemon.admit_session(stream, outcome, session).await });
    assert!(
        wait_until(STATE_WAIT, || hold.is_reached()).await,
        "the admission must reach the window"
    );

    // The peer opens a stream on the first Session in the window.
    let answer = controller.open_until_end("terminal").await;
    assert!(
        !answer.admits(),
        "an open in the window must get no admission: {answer:?}"
    );
    assert!(
        answer.ack.is_none(),
        "the replaced Session sends no answer to the open: {answer:?}"
    );
    assert!(answer.closed, "the refused open must close: {answer:?}");
    assert_eq!(
        fixture.admitted_streams(),
        0,
        "nothing starts in the window"
    );

    hold.release();
    let second = tokio::time::timeout(STATE_WAIT, admission)
        .await
        .expect("the admission must end after the release")
        .expect("the admission task must not fail")
        .expect("the second Session must be admitted");
    assert_eq!(second.id(), second_id, "the second Session is active");
    {
        let table = fixture.daemon.sessions().lock().expect("the table lock");
        assert_eq!(table.get(&peer).map(Session::id), Some(second_id));
        assert!(
            table.get_by_id(&peer, first.id()).is_none(),
            "the first Session left the table"
        );
        assert!(table.draining(&peer).is_none(), "no Session drains");
    }

    // The retry on the winner passes the gate.
    let mut retry = Controller {
        stream: second_stream,
        session: Session::new(
            fixture.daemon.identity().device_id().clone(),
            SessionMode::Linked,
            !service_wins,
        ),
    };
    let stream_id = retry.open("terminal").await;
    let answer = retry.answer(stream_id).await;
    assert!(
        answer.admits(),
        "the retry on the second Session must pass: {answer:?}"
    );
    assert_eq!(
        fixture.admitted_streams(),
        1,
        "only the retry starts the work of its provider"
    );
}

/// A granted Point passes the grant check of the gate.
///
/// A capability without a provider answers the provider refusal. The
/// terminal capability has its provider from the start of the Service.
/// Its stream passes the gate, and the Target keeps it open.
///
/// Falsification: refuse every stream with `no_grant`. The second
/// answer then holds no admission and the test goes RED.
#[tokio::test]
async fn granted_terminal_stream_passes_grant_check() {
    let fixture = Fixture::start(Relation::Grant);

    let mut controller = fixture.linked_controller().await;
    let stream_id = controller.open("screen").await;
    let answer = controller.answer(stream_id).await;
    assert_eq!(
        answer.code().as_deref(),
        Some(lptr_ipc::ERR_NO_PROVIDER),
        "a capability without a provider answers its refusal: {answer:?}"
    );
    assert!(answer.closed, "the Target must close the refused stream");
    assert_eq!(
        fixture.admitted_streams(),
        0,
        "a refused stream starts no work"
    );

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

/// A files request names the Controller by the authenticated peer.
///
/// The granted peer opens a `files` stream and sends a `stat` with the
/// `controller` field of another Point. The files provider sees the
/// Device ID of the handshake and the name of the trust record. The
/// home of the provider is a temporary folder, never the home of the
/// host.
///
/// Falsification: let the stream gate give the adapter the forged value
/// or no value. The provider then sees another Controller, and the test
/// goes RED.
#[tokio::test]
async fn a_files_request_names_the_authenticated_controller() {
    use lptr_cap_files::files_msg::{ControllerInfo, FilesMsg, decode, encode};
    let fixture = Fixture::start(Relation::Grant);
    let home = tempfile::TempDir::new().expect("the home must exist");
    fixture.daemon.files().set_home(home.path().to_path_buf());
    let mut controller = fixture.linked_controller().await;
    let stream_id = controller.open("files").await;
    assert!(controller.answer(stream_id).await.admits());

    let other = Party::new();
    let forged = ControllerInfo {
        id: other.device_id().full(),
        short_id: other.device_id().short(),
        name: "forged".to_string(),
    };
    let request = FilesMsg::Stat {
        path: String::new(),
        controller: Some(forged),
    };
    let frame = controller
        .session
        .mux_mut()
        .build_data_frame(stream_id, &encode(&request).expect("the request encodes"))
        .expect("the data frame must build");
    write_frame(&mut controller.stream, &frame)
        .await
        .expect("the request must reach the Target");
    let answer = loop {
        let frame = tokio::time::timeout(ANSWER_DEADLINE, read_frame(&mut controller.stream))
            .await
            .expect("the Target must answer inside the deadline")
            .expect("the frame must arrive");
        match controller.session.mux_mut().process_frame(&frame) {
            Ok(Some(MuxEvent::Data {
                stream_id: id,
                data,
            })) if id == stream_id => {
                break decode(&data).expect("the answer decodes");
            }
            // A credit of the Target is no answer.
            _ => {}
        }
    };
    assert!(
        matches!(answer, FilesMsg::StatInfo { .. }),
        "the stat answers: {answer:?}"
    );
    let peer = fixture.peer.device_id();
    assert_eq!(
        fixture.daemon.files().last_controller(),
        Some(ControllerInfo {
            id: peer.full(),
            short_id: peer.short(),
            name: "controller".to_string(),
        }),
        "the provider sees the authenticated peer"
    );
}

/// An agent stream from a Point without a grant is refused.
///
/// The Target controls the peer, and the peer holds no grant. The
/// `agent` stream gets `no_grant` and closes. No stream starts its work,
/// and the agent capability writes no registry file.
///
/// Falsification: admit the agent capability in the gate without the
/// grant check. The answer then admits the stream, and the test goes
/// RED.
#[tokio::test]
async fn agent_stream_without_grant_gets_no_grant() {
    let fixture = Fixture::start(Relation::ControlLink);
    let mut controller = fixture.linked_controller().await;
    let stream_id = controller.open("agent").await;
    let answer = controller.answer(stream_id).await;
    assert_eq!(
        answer.code().as_deref(),
        Some(lptr_ipc::ERR_NO_GRANT),
        "the peer without a grant gets the grant refusal: {answer:?}"
    );
    assert!(answer.closed, "the Target must close the refused stream");
    assert_eq!(
        fixture.admitted_streams(),
        0,
        "a refused stream starts no work"
    );
    assert!(
        !fixture.daemon.agent().registry_path().exists(),
        "the refusal writes no registry"
    );
}

/// A granted agent stream reaches the agent capability.
///
/// The peer holds a grant and opens an `agent` stream. The gate admits
/// it, and the count of admitted streams rises by one. An `agent_list`
/// gets `agents` with an empty list and `more: false`, and the Target
/// closes the stream.
///
/// Falsification: drop the agent arm of `StreamGate::serve`. The stream
/// then closes with no answer, and the test goes RED.
#[tokio::test]
async fn granted_agent_stream_reaches_the_service() {
    use lptr_cap_agent::agent_msg::{AgentMsg, decode, encode};
    let fixture = Fixture::start(Relation::Grant);
    fixture
        .daemon
        .agent()
        .set_search(lptr_cap_agent::probe::SearchEnv::default());
    let mut controller = fixture.linked_controller().await;
    let before = fixture.admitted_streams();
    let stream_id = controller.open("agent").await;
    assert!(controller.answer(stream_id).await.admits());
    assert_eq!(
        fixture.admitted_streams(),
        before + 1,
        "the admitted stream starts the work of its provider"
    );
    let frame = controller
        .session
        .mux_mut()
        .build_data_frame(
            stream_id,
            &encode(&AgentMsg::AgentList {}).expect("the request encodes"),
        )
        .expect("the data frame must build");
    write_frame(&mut controller.stream, &frame)
        .await
        .expect("the request must reach the Target");
    let mut answer = None;
    let mut closed = false;
    while !closed {
        let frame = tokio::time::timeout(ANSWER_DEADLINE, read_frame(&mut controller.stream))
            .await
            .expect("the Target must answer inside the deadline")
            .expect("the frame must arrive");
        match controller.session.mux_mut().process_frame(&frame) {
            Ok(Some(MuxEvent::Data {
                stream_id: id,
                data,
            })) if id == stream_id => {
                answer = Some(decode(&data).expect("the answer decodes"));
            }
            Ok(Some(MuxEvent::StreamClosed { stream_id: id })) if id == stream_id => closed = true,
            // A credit of the Target is no answer.
            _ => {}
        }
    }
    assert_eq!(
        answer,
        Some(AgentMsg::Agents {
            list: Vec::new(),
            more: false
        })
    );
}

/// Every capability without a provider names that capability.
///
/// The peer holds a grant. The Service serves the terminal, the files,
/// the clipboard, and the agent capability. Every other purpose gets the
/// provider refusal. The line of the CLI names that capability.
///
/// Falsification: answer every purpose with the terminal capability.
/// The name of the refusal then stays `terminal` and the test goes RED.
#[tokio::test]
async fn terminal_stream_with_grant_gets_no_provider() {
    let fixture = Fixture::start(Relation::Grant);
    let mut controller = fixture.linked_controller().await;

    for purpose in CAPABILITY_PURPOSES {
        if purpose == Capability::Terminal.as_wire()
            || purpose == Capability::Files.as_wire()
            || purpose == Capability::Clipboard.as_wire()
            || purpose == Capability::Agent.as_wire()
        {
            // The Service serves these capabilities. The cases of each
            // provider cover the admission of its stream.
            continue;
        }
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
    let stream_id = controller.open("screen").await;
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
        .open_stream("terminal")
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
        assert!(answer.is_ok(), "the peer holds a grant on this Service");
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
    revoke_result(revoke_reply(Arc::clone(&fixture.daemon), fixture.peer.device_id()).await)
}

/// Send `grant revoke` for one Point to the router of a Service.
///
/// The call returns the reply of the command.
async fn revoke_reply(daemon: Arc<Daemon>, point: DeviceId) -> lptr_ipc::ServerMsg {
    point_reply(daemon, lptr_ipc::CMD_GRANT_REVOKE, point).await
}

/// Send one command about one Point to the router of a Service.
///
/// The call returns the reply of the command.
async fn point_reply(daemon: Arc<Daemon>, command: &str, point: DeviceId) -> lptr_ipc::ServerMsg {
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: point.full(),
        network: None,
    })
    .expect("the params must encode");
    lptr_daemon::router::route(&daemon, command, &params).await
}

/// Start `grant revoke` for the peer on a task of its own.
fn start_revoke(fixture: &Fixture) -> JoinHandle<lptr_ipc::ServerMsg> {
    tokio::spawn(revoke_reply(
        Arc::clone(&fixture.daemon),
        fixture.peer.device_id(),
    ))
}

/// Return the refusal code of a reply, or nothing.
fn error_code(reply: &lptr_ipc::ServerMsg) -> Option<&str> {
    match reply {
        lptr_ipc::ServerMsg::Final {
            ok: false,
            error: Some(error),
            ..
        } => Some(error.code.as_str()),
        _ => None,
    }
}

/// Decode the result of a successful `grant revoke`.
fn revoke_result(reply: lptr_ipc::ServerMsg) -> lptr_ipc::GrantRevokeResult {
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
        "no synchronous exec child of the peer runs"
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

/// Wait on the test thread until `ready` answers true, or until the
/// bound passes.
///
/// A case that blocks a worker thread of the runtime uses this wait. The
/// timer of the runtime can stall during such a block.
fn wait_blocking(bound: Duration, ready: impl Fn() -> bool) -> bool {
    let deadline = std::time::Instant::now() + bound;
    while std::time::Instant::now() < deadline {
        if ready() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    ready()
}

/// Return the number of pending inbound requests of a Service.
fn pending_requests(daemon: &Daemon) -> usize {
    daemon
        .link_manager()
        .lock()
        .map(|manager| manager.inbound_requests().len())
        .unwrap_or(0)
}

/// Return whether the Target holds a grant for the peer.
fn holds_grant(fixture: &Fixture) -> bool {
    fixture
        .daemon
        .trust_store()
        .lock()
        .expect("the trust store lock must hold")
        .grant_for(&fixture.peer.device_id())
        .is_some()
}

/// The flow of the peer on its end of one link-only connection.
struct Offer {
    /// The task of the peer. It ends with the link result of the peer.
    task: JoinHandle<Result<bool, lptr_trust::TrustError>>,
    /// The symbols that the peer shows in a flow of the control kind.
    symbols: oneshot::Receiver<[u8; 3]>,
    /// The cards of the peer in a flow of the grant kind.
    ///
    /// The value also holds the index of the card of the symbols.
    cards: tokio::sync::mpsc::Receiver<(Vec<[u8; 3]>, usize)>,
    /// The pick of the person at the peer, in a flow of the grant kind.
    pick: Option<oneshot::Sender<usize>>,
    /// The link manager of the peer.
    manager: Arc<Mutex<lptr_trust::link::LinkManager>>,
    /// The cancel sender of the peer. A dropped sender cancels the flow.
    _cancel: oneshot::Sender<()>,
    /// The data directory of the peer.
    _dir: tempfile::TempDir,
}

impl Offer {
    /// Wait for the cards of the peer and return its true index.
    ///
    /// The peer builds its cards from the material of its own
    /// handshake, so it knows which card carries the symbols. A case
    /// that needs no comparison takes this value.
    async fn true_pick(&mut self) -> usize {
        let (_cards, true_index) = tokio::time::timeout(ANSWER_DEADLINE, self.cards.recv())
            .await
            .expect("the cards of the peer must arrive inside the deadline")
            .expect("the peer must show its cards");
        true_index
    }

    /// Send the pick of the person at the peer.
    fn send_pick(&mut self, pick: usize) {
        self.pick
            .take()
            .expect("the peer must wait for one pick")
            .send(pick)
            .expect("the pick must reach the peer");
    }

    /// Allow the pending request at the Service and find the card of
    /// the ceremony.
    ///
    /// The call returns the pick sender of the end that validates the
    /// pick. It also returns the index of the card of the symbols. A
    /// request of the control kind validates at the Service. An offer
    /// of the grant kind validates at the peer, the end that writes the
    /// grant.
    async fn allow(&mut self, daemon: &Daemon) -> (oneshot::Sender<usize>, usize) {
        let request_id = daemon
            .link_manager()
            .lock()
            .expect("the link manager lock must hold")
            .inbound_requests()
            .first()
            .map(|request| request.id_hex())
            .expect("the request of the peer must wait");
        // The flow registers its request a moment after the link
        // manager creates it.
        let deadline = tokio::time::Instant::now() + STATE_WAIT;
        let handles = loop {
            match daemon.decision_registry().resolve_allow(&request_id) {
                Ok(handles) => break handles,
                Err(error) => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "the request must take the allow: {error:?}"
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        };
        let mut view_rx = handles.view_rx;
        let view = tokio::time::timeout(ANSWER_DEADLINE, view_rx.recv())
            .await
            .expect("the view must arrive inside the deadline")
            .expect("the flow must send its view");
        match view {
            // The Service validates the pick of a control request.
            lptr_daemon::AllowView::Cards(cards) => {
                let symbols = tokio::time::timeout(ANSWER_DEADLINE, &mut self.symbols)
                    .await
                    .expect("the symbols of the peer must arrive inside the deadline")
                    .expect("the peer must show its symbols");
                let pick = cards
                    .cards
                    .iter()
                    .position(|card| card.as_slice() == symbols.as_slice())
                    .expect("one card must show the symbols of the peer");
                (handles.pick_tx, pick)
            }
            // The peer validates the pick of a grant offer. Its cards
            // carry the symbols that the Service shows.
            lptr_daemon::AllowView::Symbols(symbols) => {
                let (cards, _true_index) = tokio::time::timeout(ANSWER_DEADLINE, self.cards.recv())
                    .await
                    .expect("the cards of the peer must arrive inside the deadline")
                    .expect("the peer must show its cards");
                let pick = cards
                    .iter()
                    .position(|card| card.as_slice() == symbols.triple.as_slice())
                    .expect("one card of the peer must show the symbols");
                let sender = self.pick.take().expect("the peer must wait for one pick");
                (sender, pick)
            }
        }
    }
}

impl Fixture {
    /// Open a link-only connection and start one flow on each end.
    ///
    /// The Service serves its end. The peer runs a flow of the given
    /// kind on the other end. The call returns when the request of the
    /// flow waits at the Service.
    async fn start_flow(&self, kind: LinkKind) -> (JoinHandle<LinkOnlyEnd>, Offer) {
        let (stream, outcome, peer_stream, peer_outcome) = self
            .handshake_with_peer_outcome(lptr_secure::DialKind::Link)
            .await;
        let daemon = Arc::clone(&self.daemon);
        let flow = tokio::spawn(async move { daemon.serve_link_only(stream, outcome, None).await });
        let offer = self.start_offer(peer_stream, peer_outcome, kind);
        assert!(
            wait_until(STATE_WAIT, || pending_requests(&self.daemon) == 1).await,
            "the flow of the peer must wait in its pending window"
        );
        (flow, offer)
    }

    /// Run the flow of the peer on its end of one link-only connection.
    fn start_offer(
        &self,
        mut stream: client::TlsStream<tokio::io::DuplexStream>,
        outcome: lptr_secure::HandshakeOutcome,
        kind: LinkKind,
    ) -> Offer {
        let dir = tempfile::TempDir::new().expect("the data directory of the peer must exist");
        let manager = peer_link_manager(&self.peer, dir.path());
        let target = self.daemon.identity().device_id().clone();
        let (cancel, cancel_rx) = oneshot::channel::<()>();
        let (symbols_tx, symbols) = oneshot::channel();
        let (cards_tx, cards) = tokio::sync::mpsc::channel::<(Vec<[u8; 3]>, usize)>(1);
        let (pick_tx, pick_rx) = oneshot::channel::<usize>();
        let peer_manager = Arc::clone(&manager);
        let task = tokio::spawn(async move {
            lptr_trust::wire::run_initiator_with_pick(
                &mut stream,
                outcome,
                &target,
                "controller",
                kind,
                &peer_manager,
                cancel_rx,
                |_| {},
                move |_, triple| {
                    let _ = symbols_tx.send(*triple);
                },
                // The peer of a grant offer shows the cards and takes
                // the pick of its person.
                move |_id, cards, true_index| async move {
                    if cards_tx.send((cards.to_vec(), true_index)).await.is_err() {
                        return None;
                    }
                    pick_rx.await.ok()
                },
            )
            .await
            .map(|result| result.linked)
        });
        Offer {
            task,
            symbols,
            cards,
            pick: Some(pick_tx),
            manager,
            _cancel: cancel,
            _dir: dir,
        }
    }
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

/// A revoke waits for a link commit that holds the link manager.
///
/// The peer holds a grant and nothing else. It offers control of itself
/// on a link-only connection, and the person at the Target picks the
/// right card. The test stops the commit of the Target inside the link
/// manager, before its store write. The peer also stops before its own
/// commit. The flow of the Target therefore waits for the peer.
///
/// `grant revoke` runs during the stop. It must leave the store alone
/// while the commit holds the link manager. After the release the
/// commit writes the control-link marker first. The revoke then removes
/// the grant and closes the flow. The record stays with the marker and
/// keeps its link time. The revoke saw the committed marker. No commit
/// wrote a second record after the removal.
///
/// Falsification: take only the trust store in `revoke_grant_by_prefix`
/// of `lptr-daemon/src/session_lifecycle.rs`, and cancel after its
/// release. The revoke then removes the record during the stop, and the
/// commit writes a new record. The store assertions go RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_waits_for_a_link_commit_that_holds_the_link_manager() {
    let fixture = Fixture::start(Relation::Grant);
    let peer = fixture.peer.device_id();
    let (flow, mut offer) = fixture.start_flow(LinkKind::Grant).await;
    let (pick_tx, pick) = offer.allow(&fixture.daemon).await;

    // Both commits stop before their store writes.
    let peer_hold = offer
        .manager
        .lock()
        .expect("the link manager lock of the peer must hold")
        .hold_next_commit();
    let hold = fixture
        .daemon
        .link_manager()
        .lock()
        .expect("the link manager lock must hold")
        .hold_next_commit();
    pick_tx.send(pick).expect("the pick must reach the flow");
    // The held commit blocks a worker thread of the runtime, and the
    // timer of the runtime can stall. The waits of the hold therefore
    // sleep on the test thread.
    let reached = wait_blocking(STATE_WAIT, || hold.is_reached());

    let revoke = start_revoke(&fixture);
    let removed_during_commit = wait_blocking(SETTLE_WAIT, || !holds_grant(&fixture));
    hold.release();
    let revoked = tokio::time::timeout(REVOKE_BOUND + ANSWER_DEADLINE, revoke)
        .await
        .expect("the revoke must end after the release")
        .expect("the revoke task must not panic");
    let end = tokio::time::timeout(ANSWER_DEADLINE, flow)
        .await
        .expect("the flow must end inside the deadline")
        .expect("the flow task must not panic");
    peer_hold.release();
    let _ = tokio::time::timeout(ANSWER_DEADLINE, offer.task)
        .await
        .expect("the flow of the peer must end inside the deadline");
    let record = fixture
        .daemon
        .trust_store()
        .lock()
        .expect("the trust store lock must hold")
        .get(&peer)
        .cloned();

    assert!(reached, "the commit of the Target must reach its hold");
    assert!(
        !removed_during_commit,
        "the revoke must leave the store alone while a commit holds the link manager"
    );
    let revoked = revoke_result(revoked);
    assert_eq!(
        revoked.sessions_closed, 1,
        "the count must hold the link-only flow"
    );
    assert!(
        matches!(end, LinkOnlyEnd::Closed),
        "the revoke must close the flow after its commit: {end:?}"
    );
    let record = record.expect("the record must stay with the committed marker");
    assert!(
        record.control_grant.is_none(),
        "the revoke must remove the grant"
    );
    assert!(
        record.control_link.is_some(),
        "the committed control-link marker must stay"
    );
    assert_eq!(
        record.linked_at, 1000,
        "the record must keep its link time: no commit may write after the removal"
    );
}

/// A revoke cancels the link request of the Point.
///
/// The peer holds a grant and nothing else. It offers control of itself.
/// The responder of the Target runs outside the connection table, so no
/// cancel signal reaches it. A flow of the Service that reaches its
/// commit with no wait meets the same request state. The person at the
/// Target allows the offer, and the responder waits for the result of
/// the pick. `grant revoke` then removes the grant and the record.
///
/// The right pick at the peer after the revoke must link nothing. The
/// revoke cancelled the request, so the result meets no request. No
/// record of the peer comes back.
///
/// Falsification: drop the request cancel from `cancel_captured` of
/// `lptr-daemon/src/session_lifecycle.rs`. The pick then commits the
/// control-link marker, and the record assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_cancels_the_link_request_of_the_point() {
    let fixture = Fixture::start(Relation::Grant);
    let peer = fixture.peer.device_id();
    let (mut stream, outcome, peer_stream, peer_outcome) = fixture
        .handshake_with_peer_outcome(lptr_secure::DialKind::Link)
        .await;
    let manager = Arc::clone(fixture.daemon.link_manager());
    let (decision_tx, decision_rx) = oneshot::channel();
    let responder = tokio::spawn(async move {
        lptr_trust::wire::run_responder(
            &mut stream,
            outcome,
            "target",
            &manager,
            async move {
                decision_rx
                    .await
                    .unwrap_or(lptr_trust::wire::ResponderDecision::Deny)
            },
            // The offer of the grant kind takes no pick at this end.
            |_, _, _| async move { None },
            |_| {},
        )
        .await
        .map(|result| result.linked)
    });
    let mut offer = fixture.start_offer(peer_stream, peer_outcome, LinkKind::Grant);
    assert!(
        wait_until(STATE_WAIT, || pending_requests(&fixture.daemon) == 1).await,
        "the offer of the peer must wait in its pending window"
    );
    decision_tx
        .send(lptr_trust::wire::ResponderDecision::Allow)
        .expect("the allow must reach the responder");
    // The peer shows its cards after the allow of the Target.
    let pick = offer.true_pick().await;

    let revoked = revoke(&fixture).await;
    let removed = !holds_grant(&fixture);
    offer.send_pick(pick);
    let linked = tokio::time::timeout(ANSWER_DEADLINE, responder)
        .await
        .expect("the responder must end inside the deadline")
        .expect("the responder task must not panic");
    drop(offer);
    let record = fixture
        .daemon
        .trust_store()
        .lock()
        .expect("the trust store lock must hold")
        .get(&peer)
        .cloned();

    assert_eq!(
        revoked.sessions_closed, 0,
        "the responder outside the table is no counted connection"
    );
    assert!(removed, "the revoke must remove the grant");
    assert!(
        !matches!(linked, Ok(true)),
        "the pick after the revoke must link nothing: {linked:?}"
    );
    assert!(
        record.is_none(),
        "no record of the peer may come back after the revoke: {record:?}"
    );
    assert_eq!(
        pending_requests(&fixture.daemon),
        0,
        "the revoke must leave no request of the peer"
    );
}

/// The observations of one race between a verified commit and a trust
/// removal.
struct CommitRace {
    /// Whether the flow ended while the removal held the link manager.
    ended_under_locks: bool,
    /// Whether the removal stopped after both of its locks went.
    removal_stopped: bool,
    /// Whether the flow ended while the removal stood at that stop.
    ended_at_stop: bool,
    /// The record of the peer while the removal stood at that stop.
    record_at_stop: Option<PeerRecord>,
    /// The reply of the removal command.
    reply: lptr_ipc::ServerMsg,
    /// The end of the flow at the Target.
    end: LinkOnlyEnd,
    /// The link result of the flow at the peer.
    linked: Result<bool, lptr_trust::TrustError>,
    /// The record of the peer after every end.
    record: Option<PeerRecord>,
    /// The number of link requests at the Target after every end.
    pending: usize,
}

impl Fixture {
    /// Race a verified link commit of the peer against one trust removal.
    ///
    /// The peer offers control of itself, and the person picks the right
    /// card. The flow of the Target stops after the pick, before its
    /// commit. The test holds the trust store, and `start` starts the
    /// removal. The removal takes the link manager and waits for the store.
    /// The flow then goes on, and its commit waits for the link manager.
    ///
    /// A revoke first resolves the peer under a short trust lock. With
    /// `resolves_first`, `start` comes first, and a hold stops the revoke
    /// after that step. The test then holds the store and releases the
    /// hold.
    ///
    /// The test releases the store. The removal stops after both of its
    /// locks go, so the commit takes the link manager during that stop.
    /// The removal goes on after the end of the flow.
    async fn race_a_verified_commit(
        &self,
        start: fn(&Fixture) -> JoinHandle<lptr_ipc::ServerMsg>,
        resolves_first: bool,
    ) -> CommitRace {
        let peer = self.peer.device_id();
        let record = || {
            self.daemon
                .trust_store()
                .lock()
                .expect("the trust store lock must hold")
                .get(&peer)
                .cloned()
        };
        let (flow, mut offer) = self.start_flow(LinkKind::Grant).await;
        let (pick_tx, pick) = offer.allow(&self.daemon).await;
        let verified = self
            .daemon
            .hold_next_verified_link_for_test()
            .expect("the hold of the flow must arm");
        let removal = self
            .daemon
            .hold_next_removal_for_test()
            .expect("the hold of the removal must arm");
        pick_tx.send(pick).expect("the pick must reach the flow");
        // The held steps block worker threads of the runtime, and the timer
        // of the runtime can stall. The waits therefore sleep on the test
        // thread.
        assert!(
            wait_blocking(STATE_WAIT, || verified.is_reached()),
            "the flow must stop after the right pick"
        );

        let lock_trust = || {
            self.daemon
                .trust_store()
                .lock()
                .expect("the trust store lock must hold")
        };
        let (trust, command) = if resolves_first {
            let resolved = self
                .daemon
                .hold_next_resolved_revoke_for_test()
                .expect("the hold of the resolve must arm");
            let command = start(self);
            assert!(
                wait_blocking(STATE_WAIT, || resolved.is_reached()),
                "the revoke must stop after it resolved the peer"
            );
            let trust = lock_trust();
            resolved.release();
            (trust, command)
        } else {
            let trust = lock_trust();
            (trust, start(self))
        };
        let manager_taken = wait_blocking(STATE_WAIT, || {
            self.daemon.link_manager().try_lock().is_err()
        });
        if !manager_taken {
            // A panic that holds the store lock poisons it. The release
            // first lets the flow and the removal end.
            drop(trust);
            panic!("the removal must take the link manager before the trust store");
        }
        verified.release();
        let ended_under_locks = wait_blocking(SETTLE_WAIT, || flow.is_finished());
        drop(trust);

        let removal_stopped = wait_blocking(STATE_WAIT, || removal.is_reached());
        let ended_at_stop = wait_blocking(STATE_WAIT, || flow.is_finished());
        let record_at_stop = record();
        removal.release();

        let reply = tokio::time::timeout(REVOKE_BOUND + ANSWER_DEADLINE, command)
            .await
            .expect("the removal must end after the release")
            .expect("the removal task must not panic");
        let end = tokio::time::timeout(ANSWER_DEADLINE, flow)
            .await
            .expect("the flow must end inside the deadline")
            .expect("the flow task must not panic");
        let linked = tokio::time::timeout(ANSWER_DEADLINE, offer.task)
            .await
            .expect("the flow of the peer must end inside the deadline")
            .expect("the flow task of the peer must not panic");
        CommitRace {
            ended_under_locks,
            removal_stopped,
            ended_at_stop,
            record_at_stop,
            reply,
            end,
            linked,
            record: record(),
            pending: pending_requests(&self.daemon),
        }
    }
}

/// A revoke cancels a verified commit that waits for the link manager.
///
/// The peer holds a grant and nothing else. It offers control of itself
/// on a link-only connection, and the person at the Target picks the
/// right card. The commit of the Target then waits for the link manager
/// while `grant revoke` holds it. The revoke removes the grant and the
/// record. It stops after both of its locks go.
///
/// The commit takes the link manager during that stop. It must meet no
/// request, so the flow ends with a failed commit. No record and no
/// marker of the peer stay, and no request stays. The peer links
/// nothing.
///
/// Falsification: in `revoke_grant_by_prefix` of
/// `lptr-daemon/src/session_lifecycle.rs`, move `cancel_captured` after
/// the lock scope, under a new lock of the link manager only. The commit
/// then writes the control-link marker, and the record assertions go RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_cancels_a_verified_commit_that_waits_for_the_link_manager() {
    let fixture = Fixture::start(Relation::Grant);
    let race = fixture.race_a_verified_commit(start_revoke, true).await;

    assert!(
        !race.ended_under_locks,
        "the commit must wait while the revoke holds the link manager"
    );
    assert!(
        race.removal_stopped,
        "the revoke must stop after both of its locks go"
    );
    assert!(
        race.ended_at_stop,
        "the flow must end while the revoke stands at its stop"
    );
    assert!(
        race.record_at_stop.is_none(),
        "the commit must write no record after the lock scope: {:?}",
        race.record_at_stop
    );
    let revoked = revoke_result(race.reply);
    assert_eq!(revoked.name, "controller", "the revoke must name the Point");
    assert!(
        matches!(
            race.end,
            LinkOnlyEnd::Failed(lptr_trust::TrustError::RequestNotFound { .. })
        ),
        "the commit must meet no request: {:?}",
        race.end
    );
    assert!(
        !matches!(race.linked, Ok(true)),
        "the peer must link nothing: {:?}",
        race.linked
    );
    assert!(
        race.record.is_none(),
        "no record or marker of the peer may stay: {:?}",
        race.record
    );
    assert_eq!(race.pending, 0, "no request of the peer may stay");
}

/// A revoke that removes no grant closes no connection.
///
/// The first Target controls the peer, and the peer holds no grant. The
/// peer holds a linked Session and a link-only flow that asks for
/// control. `grant revoke` answers `no_grant`, and both connections stay.
///
/// The second Target holds a grant for the peer, and the peer holds the
/// same two connections. The trust file cannot take a write, so the
/// removal of the grant fails. `grant revoke` answers the store error.
/// The grant stays, both connections stay, and the Session still admits
/// a terminal stream.
///
/// Falsification: cancel the captured connections before `remove_grant`
/// in `revoke_grant_by_prefix` of `lptr-daemon/src/session_lifecycle.rs`.
/// The failed removal then closes both connections, and the second part
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoke_that_removes_no_grant_closes_no_connection() {
    // A Point without a grant.
    let fixture = Fixture::start(Relation::ControlLink);
    let (mut controller, request) = fixture.linked_session().await;
    let (flow, offer) = fixture.start_flow(LinkKind::Control).await;
    let reply = revoke_reply(Arc::clone(&fixture.daemon), fixture.peer.device_id()).await;
    let session_closed = wait_until(SETTLE_WAIT, || request.is_closed()).await;
    let flow_ended = flow.is_finished();
    let still_pending = pending_requests(&fixture.daemon);
    let session_silent = controller.silent_for(Duration::from_millis(100)).await;

    assert_eq!(
        error_code(&reply),
        Some(lptr_ipc::ERR_NO_GRANT),
        "a Point without a grant must get the refusal: {reply:?}"
    );
    assert!(!session_closed, "the refusal must leave the Session open");
    assert!(
        !flow_ended,
        "the refusal must leave the link-only flow open"
    );
    assert_eq!(still_pending, 1, "the refusal must keep the link request");
    assert!(
        session_silent,
        "the refusal must send nothing to the Session"
    );
    flow.abort();
    drop(offer);

    // A Point whose grant removal fails.
    let fixture = Fixture::start(Relation::Both);
    fixture
        .daemon
        .providers()
        .lock()
        .expect("the registry lock must hold")
        .register(Arc::new(StubProvider(Capability::Terminal)));
    let (mut controller, request) = fixture.linked_session().await;
    let (flow, offer) = fixture.start_flow(LinkKind::Grant).await;
    // A directory in the place of the trust file refuses the rename of
    // every store write.
    let trust_file = fixture._dir.path().join("trust.json");
    std::fs::remove_file(&trust_file).expect("the trust file must go");
    std::fs::create_dir(&trust_file).expect("the directory must take the place of the file");
    std::fs::write(trust_file.join("keep"), b"keep").expect("the directory must hold one file");

    let reply = revoke_reply(Arc::clone(&fixture.daemon), fixture.peer.device_id()).await;
    let session_closed = wait_until(SETTLE_WAIT, || request.is_closed()).await;
    let flow_ended = flow.is_finished();
    let still_pending = pending_requests(&fixture.daemon);
    let grant_kept = holds_grant(&fixture);

    assert_eq!(
        error_code(&reply),
        Some("io_error"),
        "a failed removal must answer the store error: {reply:?}"
    );
    assert!(grant_kept, "a failed removal must keep the grant");
    assert!(
        !session_closed,
        "a failed removal must leave the Session open"
    );
    assert!(
        !flow_ended,
        "a failed removal must leave the link-only flow open"
    );
    assert_eq!(
        still_pending, 1,
        "a failed removal must keep the link request"
    );
    let stream_id = controller.open("terminal").await;
    let answer = controller.answer(stream_id).await;
    assert!(
        answer.admits(),
        "the Session must still admit a granted stream: {answer:?}"
    );
    flow.abort();
    drop(offer);
}

/// Start `point remove` for the peer on a task of its own.
fn start_point_remove(fixture: &Fixture) -> JoinHandle<lptr_ipc::ServerMsg> {
    let daemon = Arc::clone(&fixture.daemon);
    let point = fixture.peer.device_id();
    tokio::spawn(async move { point_reply(daemon, lptr_ipc::CMD_POINT_REMOVE, point).await })
}

/// `point remove` ends a candidate that waits behind a held admission
/// slot.
///
/// Each Point controls the other one, and one linked Session is open.
/// The test holds the admission slot of the peer. A second linked
/// candidate of the peer waits for that slot. `point remove` then
/// removes the record.
///
/// The candidate must end while the test still holds the slot. Its
/// connection and the Session close, and no record of the peer stays.
/// The command succeeds after the release of the slot.
///
/// Falsification: capture only the Session row in
/// `remove_peer_by_prefix` of `lptr-daemon/src/session_lifecycle.rs`.
/// The candidate then waits for the slot, and the case goes RED.
#[tokio::test]
async fn point_remove_ends_a_candidate_behind_a_held_admission_slot() {
    let fixture = Fixture::start(Relation::Both);
    let peer = fixture.peer.device_id();
    let (mut controller, request) = fixture.linked_session().await;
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

    let removal = start_point_remove(&fixture);
    let candidate_ended = wait_until(STATE_WAIT, || candidate.is_finished()).await;
    let record_gone = fixture
        .daemon
        .trust_store()
        .lock()
        .expect("the trust store lock must hold")
        .get(&peer)
        .is_none();
    drop(slot);
    let reply = tokio::time::timeout(ANSWER_DEADLINE, removal)
        .await
        .expect("the remove must end after the release of the slot")
        .expect("the remove task must not panic");
    let admitted = candidate.await.expect("the candidate task must not panic");
    let candidate_closed = tokio::time::timeout(ANSWER_DEADLINE, read_frame(&mut waiting_peer))
        .await
        .expect("the candidate must end inside the deadline");
    let session_closed = tokio::time::timeout(ANSWER_DEADLINE, read_frame(&mut controller.stream))
        .await
        .expect("the Session must end inside the deadline");

    assert!(
        candidate_ended,
        "the remove must end the candidate while the slot is held"
    );
    assert!(
        matches!(admitted, Err(AdmissionError::TrustChanged)),
        "the remove must refuse the waiting candidate: {admitted:?}"
    );
    assert!(record_gone, "the remove must drop the record at once");
    assert!(
        matches!(reply, lptr_ipc::ServerMsg::Final { ok: true, .. }),
        "the remove must succeed: {reply:?}"
    );
    assert!(
        candidate_closed.is_err(),
        "the Target must close the connection of the waiting candidate"
    );
    assert!(
        session_closed.is_err(),
        "the Target must close the connection of the Session"
    );
    assert!(request.is_closed(), "the request of the Session must close");
}

/// `point remove` ends an active link-only Session of the Point.
///
/// The peer holds a grant and nothing else. It offers control of itself
/// on a link-only connection, and the request waits in its pending
/// window. `point remove` removes the record. It must also end the
/// link-only Session. A flow that runs on could write a marker again.
///
/// The flow ends with the closed state. An allow of the old request
/// finds no flow, and the offer of the peer links nothing. No request,
/// no record, and no marker of the peer stay.
///
/// Falsification: capture only the Session row in
/// `remove_peer_by_prefix` of `lptr-daemon/src/session_lifecycle.rs`.
/// The flow then waits on, and the case goes RED.
#[tokio::test]
async fn point_remove_ends_an_active_link_only_session() {
    let fixture = Fixture::start(Relation::Grant);
    let peer = fixture.peer.device_id();
    let (flow, offer) = fixture.start_flow(LinkKind::Grant).await;
    let request_id = fixture
        .daemon
        .link_manager()
        .lock()
        .expect("the link manager lock must hold")
        .inbound_requests()
        .first()
        .map(|request| request.id_hex())
        .expect("the request of the peer must wait");

    let reply = point_reply(
        Arc::clone(&fixture.daemon),
        lptr_ipc::CMD_POINT_REMOVE,
        peer.clone(),
    )
    .await;
    let end = tokio::time::timeout(ANSWER_DEADLINE, flow)
        .await
        .ok()
        .map(|joined| joined.expect("the flow task must not panic"));
    let allow = fixture
        .daemon
        .decision_registry()
        .resolve_allow(&request_id)
        .map(|_| ());
    let linked = tokio::time::timeout(ANSWER_DEADLINE, offer.task)
        .await
        .ok()
        .map(|joined| joined.expect("the offer task must not panic"));
    let record = fixture
        .daemon
        .trust_store()
        .lock()
        .expect("the trust store lock must hold")
        .get(&peer)
        .cloned();

    assert!(
        matches!(reply, lptr_ipc::ServerMsg::Final { ok: true, .. }),
        "the remove must succeed: {reply:?}"
    );
    assert!(
        matches!(end, Some(LinkOnlyEnd::Closed)),
        "the remove must close the link-only flow: {end:?}"
    );
    assert!(
        allow.is_err(),
        "an allow of the old request must find no flow"
    );
    assert!(
        !matches!(linked, Some(Ok(true))),
        "the closed flow must link nothing: {linked:?}"
    );
    assert_eq!(
        pending_requests(&fixture.daemon),
        0,
        "the closed flow must leave no request in the link manager"
    );
    assert!(
        record.is_none(),
        "no record or marker of the peer may stay: {record:?}"
    );
}

/// `point remove` cancels a verified commit that waits for the link
/// manager.
///
/// The peer holds a grant and nothing else. It offers control of itself
/// on a link-only connection, and the person at the Target picks the
/// right card. The commit of the Target then waits for the link manager
/// while `point remove` holds it. The remove drops the record. It stops
/// after both of its locks go.
///
/// The commit takes the link manager during that stop. It must meet no
/// request, so the flow ends with a failed commit. No record and no
/// marker of the peer stay, and no request stays. The peer links
/// nothing.
///
/// Falsification: in `remove_peer_by_prefix` of
/// `lptr-daemon/src/session_lifecycle.rs`, move `cancel_captured` after
/// the lock scope, under a new lock of the link manager only. The commit
/// then writes the control-link marker, and the record assertions go RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn point_remove_cancels_a_verified_commit_that_waits_for_the_link_manager() {
    let fixture = Fixture::start(Relation::Grant);
    let race = fixture
        .race_a_verified_commit(start_point_remove, false)
        .await;

    assert!(
        !race.ended_under_locks,
        "the commit must wait while the remove holds the link manager"
    );
    assert!(
        race.removal_stopped,
        "the remove must stop after both of its locks go"
    );
    assert!(
        race.ended_at_stop,
        "the flow must end while the remove stands at its stop"
    );
    assert!(
        race.record_at_stop.is_none(),
        "the commit must write no record after the lock scope: {:?}",
        race.record_at_stop
    );
    assert!(
        matches!(race.reply, lptr_ipc::ServerMsg::Final { ok: true, .. }),
        "the remove must succeed: {:?}",
        race.reply
    );
    assert!(
        matches!(
            race.end,
            LinkOnlyEnd::Failed(lptr_trust::TrustError::RequestNotFound { .. })
        ),
        "the commit must meet no request: {:?}",
        race.end
    );
    assert!(
        !matches!(race.linked, Ok(true)),
        "the peer must link nothing: {:?}",
        race.linked
    );
    assert!(
        race.record.is_none(),
        "no record or marker of the peer may stay: {:?}",
        race.record
    );
    assert_eq!(race.pending, 0, "no request of the peer may stay");
}

/// The time that the slow end of a Session takes in the case with two
/// connections.
const SLOW_END: Duration = Duration::from_millis(1500);

/// A revoke counts no connection that ended on its own.
///
/// The peer holds a grant, and the Target also controls the peer. One
/// linked Session is open. The test holds the end of the Session task
/// after its stream release. The Controller then closes its end, so the
/// Session loop ends at the end of the stream. The task still holds its
/// share, so the connection stays in the table.
///
/// `grant revoke` captures the connection and waits for its end. The
/// test releases the task during that wait. The revoke observes the end
/// inside its deadline, but the end came from the peer. The count must
/// stay at zero.
///
/// Falsification: count every observed end in `revoke_grant_by_prefix`
/// of `lptr-daemon/src/session_lifecycle.rs`, with no check of the
/// acknowledgement. The count then reads one, and the case goes RED.
#[tokio::test]
async fn revoke_counts_no_connection_that_ended_on_its_own() {
    let fixture = Fixture::start(Relation::Both);
    let (controller, request) = fixture.linked_session().await;
    let completion = request
        .hold_completion_for_test()
        .expect("the completion hold must arm");
    drop(controller);
    tokio::time::timeout(ANSWER_DEADLINE, completion.reached())
        .await
        .expect("the Session loop must end at the end of the stream");

    // The task ends during the wait of the revoke.
    let release = tokio::spawn(async move {
        tokio::time::sleep(COMPLETION_DELAY).await;
        completion.release();
    });
    let started = std::time::Instant::now();
    let revoked = revoke(&fixture).await;
    let elapsed = started.elapsed();
    let task_ended = request.task_is_finished();
    release.await.expect("the release task must not panic");

    assert!(
        task_ended,
        "the revoke must wait for the end of the captured connection"
    );
    assert_eq!(
        revoked.sessions_closed, 0,
        "an end at the end of the stream of the peer must add no count"
    );
    assert!(
        elapsed < REVOKE_BOUND,
        "the revoke must end within {REVOKE_BOUND:?}: {elapsed:?}"
    );
}

/// A revoke counts a quick end and a slow end inside its bound.
///
/// The peer holds a grant, and the Target also controls the peer. The
/// Point holds two connections. The first one is a linked Session, and
/// the test holds the end of its task for a while. The second one is a
/// link-only flow, and it ends at once.
///
/// The flow must end while the first connection still waits. The revoke
/// ends after the slow end, inside its bound, and it counts both
/// connections.
///
/// The case shows no difference between one wait for all ends and one
/// wait for each end in turn. An ended connection stays ready for its
/// wait. The timeout polls that wait before it reads its deadline. Both
/// forms therefore give the same count and the same end time.
#[tokio::test]
async fn revoke_counts_a_quick_end_and_a_slow_end_inside_its_bound() {
    let fixture = Fixture::start(Relation::Both);
    let (_controller, request) = fixture.linked_session().await;
    let completion = request
        .hold_completion_for_test()
        .expect("the completion hold must arm");
    let (flow, _offer) = fixture.start_flow(LinkKind::Grant).await;

    // The Session task ends a while after its loop released the stream.
    let release = tokio::spawn(async move {
        completion.reached().await;
        tokio::time::sleep(SLOW_END).await;
        let quick_end_first = flow.is_finished();
        completion.release();
        (quick_end_first, flow)
    });
    let started = std::time::Instant::now();
    let revoked = revoke(&fixture).await;
    let elapsed = started.elapsed();
    let task_ended = request.task_is_finished();
    let (quick_end_first, flow) = release.await.expect("the release task must not panic");
    let end = flow.await.expect("the flow task must not panic");

    assert!(
        quick_end_first,
        "the flow must end while the slow Session still waits"
    );
    assert!(
        matches!(end, LinkOnlyEnd::Closed),
        "the revoke must close the flow: {end:?}"
    );
    assert!(task_ended, "the count must follow the slow end too");
    assert_eq!(
        revoked.sessions_closed, 2,
        "the count must hold the slow Session and the quick flow"
    );
    assert!(
        elapsed >= SLOW_END && elapsed < REVOKE_BOUND,
        "the revoke must end after the slow end and within {REVOKE_BOUND:?}: {elapsed:?}"
    );
}

/// The wait of the case that drives a link-only flow to its safety
/// bound.
///
/// The bound of the flow covers the pending window, the verification
/// window, and a margin. The case runs on a paused clock, so the wait
/// costs no real time.
const SAFETY_WAIT: Duration = Duration::from_secs(
    lptr_trust::link::PENDING_WINDOW_SECS + lptr_trust::link::VERIFICATION_WINDOW_SECS + 120,
);

/// A link-only flow at its safety bound leaves the connection table.
///
/// The peer opens the link stream and asks for control of the Target.
/// The person at the Target allows the request, and the flow sends the
/// cards. No person picks a card there, so the wait of the flow has no
/// bound of its own. Only the safety bound of the flow ends it. The
/// case runs on a paused clock, so the bound passes at once.
///
/// The flow holds one row of the connection table while it waits. It
/// ends with the timed-out state, and its row goes with it.
///
/// Falsification: keep the share of the connection on a timed-out end
/// in `serve_link_only` of `lptr-daemon/src/lib.rs`. The row then stays,
/// and the case goes RED.
#[tokio::test(start_paused = true)]
async fn a_link_only_flow_at_its_safety_bound_leaves_the_connection_table() {
    let fixture = Fixture::start(Relation::ControlLink);
    let peer = fixture.peer.device_id();
    let rows = |daemon: &Daemon| daemon.connection_count_for_test(&peer).ok();
    let (stream, outcome, mut peer_stream) = fixture.handshake(lptr_secure::DialKind::Link).await;
    let daemon = Arc::clone(&fixture.daemon);
    let flow = tokio::spawn(async move { daemon.serve_link_only(stream, outcome, None).await });

    // The peer opens the link stream and sends its offer, then nothing.
    let mut peer_session = Session::new(
        fixture.daemon.identity().device_id().clone(),
        SessionMode::LinkOnly,
        true,
    );
    let stream_id = peer_session
        .mux_mut()
        .open_stream("link")
        .expect("the stream must open");
    let open = peer_session
        .mux()
        .build_open_stream(stream_id, "link")
        .expect("the open frame must build");
    write_frame(&mut peer_stream, &open)
        .await
        .expect("the open frame must reach the Target");
    let info = lptr_trust::wire::encode_msg(&lptr_trust::wire::LinkMsg::link_info(
        "controller",
        LinkKind::Control,
    ))
    .expect("the request must encode");
    let data = peer_session
        .mux_mut()
        .build_data_frame(stream_id, &info)
        .expect("the data frame must build");
    write_frame(&mut peer_stream, &data)
        .await
        .expect("the request must reach the Target");
    assert!(
        wait_until(STATE_WAIT, || pending_requests(&fixture.daemon) == 1).await,
        "the request of the peer must wait in its pending window"
    );

    // The person allows the request. The flow then waits for the pick.
    let request_id = fixture
        .daemon
        .link_manager()
        .lock()
        .expect("the link manager lock must hold")
        .inbound_requests()
        .first()
        .map(|request| request.id_hex())
        .expect("the request of the peer must wait");
    let deadline = tokio::time::Instant::now() + STATE_WAIT;
    let handles = loop {
        match fixture
            .daemon
            .decision_registry()
            .resolve_allow(&request_id)
        {
            Ok(handles) => break handles,
            Err(error) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the request must take the allow: {error:?}"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    };
    let mut view_rx = handles.view_rx;
    let view = tokio::time::timeout(ANSWER_DEADLINE, view_rx.recv())
        .await
        .expect("the cards must arrive inside the deadline")
        .expect("the flow must send the cards");
    assert!(
        matches!(view, lptr_daemon::AllowView::Cards(_)),
        "the Target of a control request must show the cards"
    );
    let row_while_waiting = rows(&fixture.daemon);

    let end = tokio::time::timeout(SAFETY_WAIT, flow)
        .await
        .expect("the safety bound must end the flow")
        .expect("the flow task must not panic");
    let rows_after_end = rows(&fixture.daemon);
    drop((handles.pick_tx, handles.result_rx, view_rx, peer_stream));

    assert_eq!(
        row_while_waiting,
        Some(1),
        "the waiting flow must hold one row of the connection table"
    );
    assert!(
        matches!(end, LinkOnlyEnd::TimedOut),
        "only the safety bound may end the silent flow: {end:?}"
    );
    assert_eq!(
        rows_after_end,
        Some(0),
        "the timed-out flow must leave the connection table"
    );
}

/// The candidates that the case opens above the admission place.
const EXTRA_CANDIDATES: usize = 5;

/// A linked peer builds no admission queue.
///
/// One Session of the peer is open, and the case holds the admission
/// slot of that Point. One candidate therefore waits inside its
/// admission. The peer then opens five more authenticated connections.
/// Each one finds no admission place, and the Service closes it at
/// once. The connection table of the peer holds two rows at every
/// step: the open Session and the one waiting candidate. The Session
/// answers a stream after the refusals, so it stands.
///
/// Falsification: drop the `reserve_admission_place` call of
/// `admit_session` in `lptr-daemon/src/session_lifecycle.rs`. Every
/// extra candidate then waits for the slot, the row count rises above
/// two, and the case goes RED.
#[tokio::test]
async fn a_linked_peer_fills_no_admission_queue() {
    let fixture = Fixture::start(Relation::Both);
    let peer = fixture.peer.device_id();
    let rows = |daemon: &Daemon| daemon.connection_count_for_test(&peer).ok();
    let (mut controller, _request) = fixture.linked_session().await;

    // The held slot keeps the first candidate inside its admission.
    let slot = fixture
        .daemon
        .hold_admission_for_test(peer.clone())
        .await
        .expect("the admission slot must lock");
    let (stream, outcome, _waiting_peer) = fixture.handshake(lptr_secure::DialKind::Linked).await;
    let session = Session::new(outcome.peer_device_id().clone(), outcome.mode(), false);
    let daemon = Arc::clone(&fixture.daemon);
    let waiting = tokio::spawn(async move {
        daemon
            .admit_session(stream, outcome, session)
            .await
            .map(|admitted| admitted.id())
    });
    assert!(
        wait_until(STATE_WAIT, || rows(&fixture.daemon) == Some(2)).await,
        "the Session and the waiting candidate must hold the two rows"
    );

    // Every further candidate of the peer finds no place.
    for candidate in 0..EXTRA_CANDIDATES {
        let (stream, outcome, mut peer_stream) =
            fixture.handshake(lptr_secure::DialKind::Linked).await;
        let session = Session::new(outcome.peer_device_id().clone(), outcome.mode(), false);
        let refused = tokio::time::timeout(
            ANSWER_DEADLINE,
            fixture.daemon.admit_session(stream, outcome, session),
        )
        .await
        .expect("the refusal must come inside the deadline");
        assert!(
            matches!(refused, Err(AdmissionError::NoAdmissionPlace)),
            "candidate {candidate} must find no admission place: {refused:?}"
        );
        assert_eq!(
            rows(&fixture.daemon),
            Some(2),
            "candidate {candidate} must add no row to the connection table"
        );
        let closed = tokio::time::timeout(ANSWER_DEADLINE, read_frame(&mut peer_stream))
            .await
            .expect("the refused candidate must end inside the deadline");
        assert!(
            closed.is_err(),
            "the Service must close candidate {candidate} at once"
        );
    }

    // The open Session still serves the peer. The Target holds no
    // provider for the screen, so the answer names that provider.
    let stream_id = controller.open("screen").await;
    let answer = controller.answer(stream_id).await;
    assert_eq!(
        answer.code().as_deref(),
        Some(lptr_ipc::ERR_NO_PROVIDER),
        "the Session of the peer must stand after the refusals: {answer:?}"
    );

    // The waiting candidate takes the slot at its release.
    drop(slot);
    tokio::time::timeout(STATE_WAIT, waiting)
        .await
        .expect("the waiting candidate must end inside the bound")
        .expect("the candidate task must not panic")
        .expect("the waiting candidate must take the released slot");
}

/// A link-only flow that the Service closes writes its end line.
///
/// The peer holds a grant and nothing else. It offers control of itself
/// on a link-only connection, and the request waits in its pending
/// window. `point remove` removes the record and closes the flow. The
/// Service then drops the responder of the flow.
///
/// The log of the Service holds one line of the flow end of that
/// responder. The line names the request and the failed end.
///
/// Falsification: mark the log of the flow as written at its creation
/// in `FlowLog::new` of `lptr-trust/src/wire.rs`. The closed flow then
/// writes no line, and the case goes RED.
#[tokio::test]
async fn a_closed_link_only_flow_writes_its_end_line() {
    let sink = LogSink::new();
    let writer = sink.clone();
    let _guard = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("info"))
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .finish()
        .set_default();

    let fixture = Fixture::start(Relation::Grant);
    let peer = fixture.peer.device_id();
    let (flow, offer) = fixture.start_flow(LinkKind::Grant).await;
    let request_id = fixture
        .daemon
        .link_manager()
        .lock()
        .expect("the link manager lock must hold")
        .inbound_requests()
        .first()
        .map(|request| request.id_hex())
        .expect("the request of the peer must wait");

    let reply = point_reply(
        Arc::clone(&fixture.daemon),
        lptr_ipc::CMD_POINT_REMOVE,
        peer.clone(),
    )
    .await;
    let end = tokio::time::timeout(ANSWER_DEADLINE, flow)
        .await
        .ok()
        .map(|joined| joined.expect("the flow task must not panic"));
    drop(offer);

    assert!(
        matches!(reply, lptr_ipc::ServerMsg::Final { ok: true, .. }),
        "the remove must succeed: {reply:?}"
    );
    assert!(
        matches!(end, Some(LinkOnlyEnd::Closed)),
        "the remove must close the link-only flow: {end:?}"
    );
    let log = sink.text();
    let lines: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("link flow ended") && line.contains("(role responder,"))
        .collect();
    assert_eq!(
        lines.len(),
        1,
        "the closed flow must write one end line of the responder: {log}"
    );
    assert!(
        lines[0].contains(&request_id) && lines[0].contains("end failed)"),
        "the line must name the request and the failed end: {}",
        lines[0]
    );
}

// ---------------------------------------------------------------------------
// A requester that closes after the pick
// ---------------------------------------------------------------------------

/// Send one link message of the peer on the link stream.
async fn send_peer_link_message(
    stream: &mut client::TlsStream<tokio::io::DuplexStream>,
    session: &mut Session,
    stream_id: u32,
    msg: &lptr_trust::wire::LinkMsg,
) {
    let body = lptr_trust::wire::encode_msg(msg).expect("the message must encode");
    let frame = session
        .mux_mut()
        .build_data_frame(stream_id, &body)
        .expect("the data frame must build");
    write_frame(stream, &frame)
        .await
        .expect("the message must reach the Target");
}

/// Read the next link message of the Target at the peer.
async fn read_target_link_message(
    stream: &mut client::TlsStream<tokio::io::DuplexStream>,
    session: &mut Session,
) -> lptr_trust::wire::LinkMsg {
    loop {
        let frame = tokio::time::timeout(ANSWER_DEADLINE, read_frame(stream))
            .await
            .expect("the Target must answer inside the deadline")
            .expect("the Target must send a frame");
        if let Ok(Some(MuxEvent::Data { data, .. })) = session.mux_mut().process_frame(&frame) {
            return lptr_trust::wire::decode_msg(&data).expect("the message must decode");
        }
    }
}

/// A requester that closes after the pick reads as a failure.
///
/// The peer asks for control of the Target, and the person there allows
/// the request with `grant allow`. The person picks the card of the
/// symbols of the peer. The Target therefore sends a result that admits
/// the link. The peer then closes its stream and sends no `link_ack`.
///
/// The flow of the Target ends with the close of the peer, not with a
/// cancel of the requester. `grant allow` therefore gets the final of a
/// failed link and no cancelled state. Its command then exits with
/// code 1. The Target writes no grant, and no request stays.
///
/// Falsification: count a closed stream as the cancel of the requester
/// in `ResponderOutcome::cancelled_by_requester` of
/// `lptr-daemon/src/lib.rs`. The state assertion then goes RED.
#[tokio::test]
async fn a_requester_close_after_the_pick_is_no_cancel() {
    let fixture = Fixture::start(Relation::ControlLink);
    let peer = fixture.peer.device_id();
    let (stream, outcome, mut peer_stream, peer_outcome) = fixture
        .handshake_with_peer_outcome(lptr_secure::DialKind::Link)
        .await;
    let daemon = Arc::clone(&fixture.daemon);
    let flow = tokio::spawn(async move { daemon.serve_link_only(stream, outcome, None).await });

    // The peer opens the link stream and asks for control.
    let mut peer_session = Session::new(
        fixture.daemon.identity().device_id().clone(),
        SessionMode::LinkOnly,
        true,
    );
    let stream_id = peer_session
        .mux_mut()
        .open_stream("link")
        .expect("the stream must open");
    let open = peer_session
        .mux()
        .build_open_stream(stream_id, "link")
        .expect("the open frame must build");
    write_frame(&mut peer_stream, &open)
        .await
        .expect("the open frame must reach the Target");
    send_peer_link_message(
        &mut peer_stream,
        &mut peer_session,
        stream_id,
        &lptr_trust::wire::LinkMsg::link_info("controller", LinkKind::Control),
    )
    .await;
    assert!(
        wait_until(STATE_WAIT, || pending_requests(&fixture.daemon) == 1).await,
        "the request of the peer must wait in its pending window"
    );
    let request_id = fixture
        .daemon
        .link_manager()
        .lock()
        .expect("the link manager lock must hold")
        .inbound_requests()
        .first()
        .map(|request| request.id_hex())
        .expect("the request of the peer must wait");

    // The person at the Target runs `grant allow` over the IPC socket.
    let socket_dir = tempfile::TempDir::new().expect("the socket directory must exist");
    let socket = socket_dir.path().join("allow.sock");
    let listener = tokio::net::UnixListener::bind(&socket).expect("the socket must bind");
    // SAFETY: getuid has no precondition and cannot fail.
    let uid = unsafe { libc::getuid() };
    let server = lptr_daemon::ipc_server::IpcServer::new(Arc::clone(&fixture.daemon), uid);
    let mut client = tokio::net::UnixStream::connect(&socket)
        .await
        .expect("the client must connect");
    let (accepted, _) = listener.accept().await.expect("the server must accept");
    server.handle_connection(accepted).await;
    let params = lptr_ipc::encode_body(&lptr_ipc::IdParams {
        id: request_id.clone(),
    })
    .expect("the params must encode");
    lptr_ipc::write_msg(
        &mut client,
        &lptr_ipc::ClientMsg::Request {
            v: lptr_ipc::PROTOCOL_VERSION,
            cmd: lptr_ipc::CMD_GRANT_ALLOW.to_string(),
            params,
        },
    )
    .await
    .expect("the request must go out");
    let cards = match tokio::time::timeout(ANSWER_DEADLINE, lptr_ipc::read_msg(&mut client))
        .await
        .expect("the cards must arrive inside the deadline")
        .expect("the message must decode")
    {
        lptr_ipc::ServerMsg::Update { body } => {
            lptr_ipc::decode_body::<lptr_ipc::GrantAllowResult>(&body)
                .expect("the update must carry the cards")
                .cards
        }
        other => panic!("the command must show the cards: {other:?}"),
    };

    // The person picks the card of the symbols of the peer.
    let material = peer_outcome
        .sas_material()
        .expect("the handshake must give the material of the symbols");
    let symbols = lptr_trust::verify::triple_from_material(material);
    let pick = cards
        .iter()
        .position(|card| card.as_slice() == symbols.as_slice())
        .expect("one card must show the symbols of the peer");
    let input = lptr_ipc::encode_body(&lptr_ipc::PickInput { pick }).expect("the pick must encode");
    lptr_ipc::write_msg(&mut client, &lptr_ipc::ClientMsg::Input { body: input })
        .await
        .expect("the pick must go out");

    // The peer reads the result that admits the link, then closes.
    let admitted = loop {
        match read_target_link_message(&mut peer_stream, &mut peer_session).await {
            lptr_trust::wire::LinkMsg::VerifyResult { ok, .. } => break ok,
            _ => continue,
        }
    };
    drop(peer_stream);

    let answer = tokio::time::timeout(ANSWER_DEADLINE, lptr_ipc::read_msg(&mut client))
        .await
        .expect("the final must arrive inside the deadline")
        .expect("the final must decode");
    let end = tokio::time::timeout(ANSWER_DEADLINE, flow)
        .await
        .expect("the flow must end inside the deadline")
        .expect("the flow task must not panic");
    let record = fixture
        .daemon
        .trust_store()
        .lock()
        .expect("the trust store lock must hold")
        .get(&peer)
        .cloned();

    assert!(admitted, "the right pick must admit the link");
    match &end {
        LinkOnlyEnd::Done(result) => assert_eq!(
            result.end,
            lptr_trust::wire::FlowEnd::ClosedByPeer,
            "the flow must name the close of the peer"
        ),
        other => panic!("the flow must run to its end: {other:?}"),
    }
    let result = match answer {
        lptr_ipc::ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        } => lptr_ipc::decode_body::<lptr_ipc::GrantPickResult>(&body)
            .expect("the final must carry the result of the pick"),
        other => panic!("the command must end with a final result: {other:?}"),
    };
    assert_ne!(
        result.state.as_deref(),
        Some("cancelled"),
        "a closed stream must not read as the cancel of the requester"
    );
    assert!(!result.correct, "the command must report no link");
    assert!(
        record.is_some_and(|record| record.control_grant.is_none()),
        "the Target must write no grant for the peer"
    );
    assert_eq!(
        pending_requests(&fixture.daemon),
        0,
        "no request may stay after the flow"
    );
}
