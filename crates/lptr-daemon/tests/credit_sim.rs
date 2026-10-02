//! Simulation tests for the stream handles and the credit of a Session.
//!
//! One end runs the session task of the Service. The test drives the
//! other end frame by frame, because no capability command exists yet.
//! The two ends meet over a tokio duplex stream, and no real network
//! takes part.

mod common;

use common::exec::ExecFixture;
use common::{Party, accept_as, dial_as};
use lptr_cap_terminal::session_msg::SessionMsg;
use lptr_daemon::{STREAM_INBOUND_DEPTH, SessionCmd, StreamEvent, StreamHandle, run_session};
use lptr_identity::DeviceId;
use lptr_proto::{INITIAL_STREAM_CREDIT, MAX_FRAME_PAYLOAD, MessageType, encode_inner_header};
use lptr_secure::SessionMode;
use lptr_secure::mux::{CreditDirection, Mux, MuxEvent};
use lptr_secure::session::{Session, SessionTable, read_frame, write_frame};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::duplex;
use tokio_rustls::client;

/// The buffer size of the in-memory connection.
const DUPLEX_SIZE: usize = 256 * 1024;

/// The bound of one step of a case.
const STEP: Duration = Duration::from_secs(5);

/// The bytes of the connection of a case whose peer stops reading.
///
/// Each TLS record is larger. A write of the Service therefore waits
/// until the peer reads.
const FULL_DUPLEX_SIZE: usize = 16;

/// How long the peer of such a case reads nothing.
const READ_PAUSE: Duration = Duration::from_millis(300);

/// The purpose of the streams of these cases.
const PURPOSE: &str = "terminal";

/// One Service session task with a raw peer on the other end.
struct Fixture {
    /// The command channel of the session task.
    commands: tokio::sync::mpsc::Sender<SessionCmd>,
    /// The stream of the raw peer.
    peer_stream: client::TlsStream<tokio::io::DuplexStream>,
    /// The session record of the raw peer.
    peer_session: Session,
    /// The session table of the Service end.
    sessions: Arc<Mutex<SessionTable>>,
    /// The Device ID of the raw peer.
    peer_id: DeviceId,
}

impl Fixture {
    /// Run one handshake and start the session task of the Service.
    async fn start() -> Self {
        Self::start_with(DUPLEX_SIZE).await
    }

    /// Start the fixture over a connection that holds `size` bytes.
    async fn start_with(size: usize) -> Self {
        let dialer = Party::new();
        let listener = Party::new();
        let peer_id = dialer.device_id();
        let service_id = listener.device_id();

        let (client_io, server_io) = duplex(size);
        let known = vec![dialer.spki.clone()];
        let listen =
            tokio::spawn(async move { accept_as(server_io, &listener, known, false).await });
        let (peer_stream, _) = dial_as(client_io, &dialer, service_id.clone())
            .await
            .expect("the dial must pass");
        let (service_stream, _) = listen
            .await
            .expect("the listen task must finish")
            .expect("the listen must pass");

        let service_session = Session::new(peer_id.clone(), SessionMode::Linked, false);
        let session_id = service_session.id();
        let established = service_session.established_at();
        let sessions = Arc::new(Mutex::new(SessionTable::new(service_id)));
        sessions
            .lock()
            .expect("the table lock must hold")
            .insert(service_session);

        let channels: Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<SessionCmd>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (commands, cmd_rx) = tokio::sync::mpsc::channel::<SessionCmd>(16);
        channels
            .lock()
            .expect("the channel lock must hold")
            .insert(peer_id.clone(), commands.clone());

        let task_sessions = Arc::clone(&sessions);
        let task_channels = Arc::clone(&channels);
        let task_peer = peer_id.clone();
        tokio::spawn(async move {
            run_session(
                service_stream,
                task_peer,
                (session_id, established),
                task_sessions,
                task_channels,
                cmd_rx,
            )
            .await;
        });

        Self {
            commands,
            peer_stream,
            peer_session: Session::new(peer_id.clone(), SessionMode::Linked, true),
            sessions,
            peer_id,
        }
    }

    /// Ask the session task for one stream and take its handle.
    async fn open(&self, purpose: &str) -> StreamHandle {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.commands
            .send(SessionCmd::OpenStream {
                purpose: purpose.to_string(),
                reply: reply_tx,
            })
            .await
            .expect("the command must reach the session");
        tokio::time::timeout(STEP, reply_rx)
            .await
            .expect("the session must answer inside the bound")
            .expect("the reply channel must stay")
            .expect("the stream must open")
    }

    /// Read one frame of the Service and take its event.
    async fn next_event(&mut self) -> MuxEvent {
        loop {
            let frame = tokio::time::timeout(STEP, read_frame(&mut self.peer_stream))
                .await
                .expect("a frame must arrive inside the bound")
                .expect("the frame must read");
            if let Some(event) = self
                .peer_session
                .mux_mut()
                .process_frame(&frame)
                .expect("the frame of the Service must be valid")
            {
                return event;
            }
        }
    }

    /// Send one DATA frame of the peer inside its credit.
    async fn send_data(&mut self, stream_id: u32, body: &[u8]) {
        let frame = self
            .peer_session
            .mux_mut()
            .build_data_frame(stream_id, body)
            .expect("the data frame must build");
        write_frame(&mut self.peer_stream, &frame)
            .await
            .expect("the frame must reach the Service");
    }

    /// Send one DATA frame of the peer inside its credit, or report
    /// that the credit refused it.
    async fn try_send_data(&mut self, stream_id: u32, body: &[u8]) -> bool {
        let Ok(frame) = self
            .peer_session
            .mux_mut()
            .build_data_frame(stream_id, body)
        else {
            return false;
        };
        write_frame(&mut self.peer_stream, &frame)
            .await
            .expect("the frame must reach the Service");
        true
    }

    /// Send one DATA frame without the credit rule.
    ///
    /// A peer writes its own bytes. The frame therefore skips the mux of
    /// this end.
    async fn send_data_over_credit(&mut self, stream_id: u32, body: &[u8]) {
        let mut frame = Vec::from(encode_inner_header(MessageType::Data, stream_id));
        frame.extend_from_slice(body);
        write_frame(&mut self.peer_stream, &frame)
            .await
            .expect("the frame must reach the Service");
    }

    /// Give credit back to the Service.
    async fn send_credit(&mut self, stream_id: u32, bytes: u32) {
        let frame = self
            .peer_session
            .mux_mut()
            .build_credit(stream_id, bytes)
            .expect("the credit frame must build")
            .expect("the credit must carry bytes");
        write_frame(&mut self.peer_stream, &frame)
            .await
            .expect("the frame must reach the Service");
    }

    /// Close one stream from the peer end.
    async fn close_stream(&mut self, stream_id: u32) {
        let frame = self
            .peer_session
            .mux()
            .build_close_stream(stream_id)
            .expect("the close frame must build");
        self.peer_session.mux_mut().close_stream(stream_id);
        write_frame(&mut self.peer_stream, &frame)
            .await
            .expect("the frame must reach the Service");
    }

    /// Wait until the Session of the Service is gone.
    async fn wait_for_session_end(&self) -> bool {
        for _ in 0..100 {
            let gone = self
                .sessions
                .lock()
                .expect("the table lock must hold")
                .get(&self.peer_id)
                .is_none();
            if gone {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }
}

/// Take the next inbound event of a handle inside the bound.
async fn handle_event(handle: &mut StreamHandle) -> Option<StreamEvent> {
    tokio::time::timeout(STEP, handle.recv())
        .await
        .expect("the handle must report inside the bound")
}

/// The session opens a stream and carries the messages of its handle.
///
/// The peer reads the open frame with the purpose, then the body of the
/// handle as one DATA frame. A body of the peer reaches the handle
/// unchanged.
///
/// Falsification: drop the `open_streams.insert` line of the
/// `SessionCmd::OpenStream` arm (`src/lib.rs`). The session then routes
/// nothing, and the read of the handle goes RED.
#[tokio::test]
async fn open_stream_carries_both_directions() {
    let mut fixture = Fixture::start().await;
    let mut handle = fixture.open(PURPOSE).await;

    match fixture.next_event().await {
        MuxEvent::StreamOpened { stream_id, purpose } => {
            assert_eq!(
                stream_id, handle.id,
                "the peer reads the stream of the handle"
            );
            assert_eq!(purpose, PURPOSE, "the open frame carries the purpose");
        }
        other => panic!("expected the open of the stream, got {other:?}"),
    }

    handle
        .send(b"from the service".to_vec())
        .await
        .expect("the body must reach the session");
    match fixture.next_event().await {
        MuxEvent::Data { stream_id, data } => {
            assert_eq!(stream_id, handle.id);
            assert_eq!(data, b"from the service");
        }
        other => panic!("expected the data of the handle, got {other:?}"),
    }

    let stream_id = handle.id;
    fixture.send_data(stream_id, b"from the peer").await;
    match handle_event(&mut handle).await {
        Some(StreamEvent::Data(data)) => assert_eq!(data, b"from the peer"),
        other => panic!("expected the data of the peer, got {other:?}"),
    }
}

/// The close of the peer reaches the handle.
///
/// Falsification: remove the `StreamClosed` arm that reads
/// `open_streams` (`src/lib.rs`). The handle then reads no close, and
/// the case goes RED at the bound.
#[tokio::test]
async fn peer_close_reaches_the_handle() {
    let mut fixture = Fixture::start().await;
    let mut handle = fixture.open(PURPOSE).await;
    let stream_id = handle.id;
    assert!(matches!(
        fixture.next_event().await,
        MuxEvent::StreamOpened { .. }
    ));

    fixture.close_stream(stream_id).await;
    match handle_event(&mut handle).await {
        Some(StreamEvent::Closed) => {}
        other => panic!("expected the close, got {other:?}"),
    }
    // The session dropped its side, so the handle reads nothing more.
    assert!(
        handle_event(&mut handle).await.is_none(),
        "the handle ends after the close"
    );
}

/// The credit of the peer reaches the handle.
///
/// Falsification: drop the `MuxEvent::Credit` arm of the session loop
/// (`src/lib.rs`). The handle then reads no credit, and the case goes
/// RED at the bound.
#[tokio::test]
async fn credit_refill_reaches_the_handle() {
    let mut fixture = Fixture::start().await;
    let mut handle = fixture.open(PURPOSE).await;
    let stream_id = handle.id;
    assert!(matches!(
        fixture.next_event().await,
        MuxEvent::StreamOpened { .. }
    ));

    // The Service sends a body, so the peer holds room to grant.
    handle
        .send(vec![7u8; 4096])
        .await
        .expect("the body must reach the session");
    assert!(matches!(fixture.next_event().await, MuxEvent::Data { .. }));

    fixture.send_credit(stream_id, 4096).await;
    match handle_event(&mut handle).await {
        Some(StreamEvent::Credit(bytes)) => assert_eq!(bytes, 4096),
        other => panic!("expected the credit, got {other:?}"),
    }
}

/// A body over the credit waits, and the refill sends it.
///
/// The handle writes more than one window. The peer reads one window,
/// gives the credit back, and then reads the rest. The Service never
/// sends over the window.
///
/// Falsification: let the `NoSendCredit` arm of `send_stream_body`
/// (`src/lib.rs`) drop the body instead of keeping it. The byte count
/// after the refill then goes RED.
#[tokio::test]
async fn outbound_body_waits_for_credit() {
    let mut fixture = Fixture::start().await;
    let handle = fixture.open(PURPOSE).await;
    let stream_id = handle.id;
    assert!(matches!(
        fixture.next_event().await,
        MuxEvent::StreamOpened { .. }
    ));

    // The writer runs on its own task. It fills the window and waits.
    let block = MAX_FRAME_PAYLOAD;
    let blocks = INITIAL_STREAM_CREDIT as usize / block + 1;
    let writer = tokio::spawn(async move {
        for index in 0..blocks {
            let byte = u8::try_from(index % 251).unwrap_or(0);
            handle
                .send(vec![byte; block])
                .await
                .expect("the body must reach the session");
        }
        handle
    });

    let mut read = 0usize;
    while read + block <= INITIAL_STREAM_CREDIT as usize {
        match fixture.next_event().await {
            MuxEvent::Data {
                stream_id: id,
                data,
            } => {
                assert_eq!(id, stream_id);
                read += data.len();
            }
            other => panic!("expected the data of the handle, got {other:?}"),
        }
    }
    assert!(
        read + block > INITIAL_STREAM_CREDIT as usize,
        "the window holds {read} bytes"
    );

    // The window of the peer is nearly empty. No further frame arrives.
    let quiet = tokio::time::timeout(
        Duration::from_millis(300),
        read_frame(&mut fixture.peer_stream),
    )
    .await;
    assert!(quiet.is_err(), "the Service must wait for the credit");

    // The peer takes the bytes and gives the credit back.
    fixture.send_credit(stream_id, read as u32).await;
    match fixture.next_event().await {
        MuxEvent::Data {
            stream_id: id,
            data,
        } => {
            assert_eq!(id, stream_id);
            read += data.len();
        }
        other => panic!("expected the rest of the body, got {other:?}"),
    }
    assert_eq!(read, blocks * block, "every byte must arrive");

    let handle = tokio::time::timeout(STEP, writer)
        .await
        .expect("the writer must finish")
        .expect("the writer task must not panic");
    drop(handle);
}

/// The bytes that the owner consumed return to the peer as credit.
///
/// Falsification: let the `StreamOut::Consumed` arm of the session loop
/// (`src/lib.rs`) send nothing. The peer then reads no credit, and the
/// case goes RED at the bound.
#[tokio::test]
async fn consumed_bytes_grant_credit_to_the_peer() {
    let mut fixture = Fixture::start().await;
    let mut handle = fixture.open(PURPOSE).await;
    let stream_id = handle.id;
    assert!(matches!(
        fixture.next_event().await,
        MuxEvent::StreamOpened { .. }
    ));

    fixture.send_data(stream_id, &[3u8; 2048]).await;
    match handle_event(&mut handle).await {
        Some(StreamEvent::Data(data)) => assert_eq!(data.len(), 2048),
        other => panic!("expected the data of the peer, got {other:?}"),
    }
    assert_eq!(
        fixture
            .peer_session
            .mux()
            .credit_for(stream_id, CreditDirection::Send),
        Some(INITIAL_STREAM_CREDIT - 2048),
        "the peer paid for the bytes"
    );

    handle
        .grant_credit(2048)
        .await
        .expect("the report must reach the session");
    match fixture.next_event().await {
        MuxEvent::Credit {
            stream_id: id,
            bytes,
        } => {
            assert_eq!(id, stream_id);
            assert_eq!(bytes, 2048);
        }
        other => panic!("expected the credit of the Service, got {other:?}"),
    }
    assert_eq!(
        fixture
            .peer_session
            .mux()
            .credit_for(stream_id, CreditDirection::Send),
        Some(INITIAL_STREAM_CREDIT),
        "the peer may send the window again"
    );
}

/// Data over the credit closes the Session.
///
/// The peer fills the window and sends one frame more. The Service
/// closes the Session, and its table drops the entry.
///
/// Falsification: remove the credit check in `Mux::handle_data`
/// (`crates/lptr-secure/src/mux.rs`). The Session then stays open, and
/// both assertions go RED.
#[tokio::test]
async fn over_credit_closes_session() {
    let mut fixture = Fixture::start().await;
    let handle = fixture.open(PURPOSE).await;
    let stream_id = handle.id;
    assert!(matches!(
        fixture.next_event().await,
        MuxEvent::StreamOpened { .. }
    ));

    // The window holds sixteen full frames and a remainder.
    let block = vec![0xa5u8; MAX_FRAME_PAYLOAD];
    let frames = INITIAL_STREAM_CREDIT as usize / MAX_FRAME_PAYLOAD;
    for _ in 0..frames {
        fixture.send_data(stream_id, &block).await;
    }
    // One frame more than the window. The mux of the peer refuses to
    // build it, so the frame skips that check.
    fixture.send_data_over_credit(stream_id, &block).await;

    assert!(
        fixture.wait_for_session_end().await,
        "the over-credit frame must close the Session"
    );
    let end = tokio::time::timeout(STEP, read_frame(&mut fixture.peer_stream)).await;
    assert!(
        matches!(end, Ok(Err(_))),
        "the peer must read the end of the stream: {end:?}"
    );
}

/// A credit flood for unknown streams grows no table.
///
/// The peer sends credit for streams that no end opened. The Session
/// stays open, and a later message still crosses.
///
/// Falsification: let `Mux::handle_credit`
/// (`crates/lptr-secure/src/mux.rs`) insert a stream entry for an
/// unknown ID. The Session then holds entries that no stream owns, and
/// the stream count assertion goes RED.
#[tokio::test]
async fn credit_flood_for_unknown_streams_changes_nothing() {
    let mut fixture = Fixture::start().await;
    let mut handle = fixture.open(PURPOSE).await;
    let stream_id = handle.id;
    assert!(matches!(
        fixture.next_event().await,
        MuxEvent::StreamOpened { .. }
    ));

    for unknown in [4u32, 6, 8, 10, 12] {
        let body = lptr_proto::CreditMsg {
            stream_id: unknown,
            bytes: 4096,
        }
        .encode();
        let mut frame = Vec::from(encode_inner_header(
            MessageType::Credit,
            lptr_proto::CONTROL_STREAM,
        ));
        frame.extend_from_slice(&body);
        write_frame(&mut fixture.peer_stream, &frame)
            .await
            .expect("the frame must reach the Service");
    }

    // The Session still carries its one stream.
    fixture.send_data(stream_id, b"still here").await;
    match handle_event(&mut handle).await {
        Some(StreamEvent::Data(data)) => assert_eq!(data, b"still here"),
        other => panic!("expected the data of the peer, got {other:?}"),
    }
    let streams = fixture
        .sessions
        .lock()
        .expect("the table lock must hold")
        .get(&fixture.peer_id)
        .expect("the Session must stand")
        .mux()
        .data_stream_count();
    assert_eq!(streams, 1, "the flood must open no stream");
}

/// The link stream carries its messages without credit.
///
/// The link ceremony runs on a link-only session. Its stream stays
/// outside the credit rule, so more than one window crosses it.
///
/// Falsification: drop the `link_only` test in `Mux::new_stream`
/// (`crates/lptr-secure/src/mux.rs`). The build of a frame then fails
/// after one window, and the case goes RED.
#[test]
fn link_stream_has_no_credit() {
    let mut initiator = Mux::new(true, true);
    let mut responder = Mux::new(false, true);
    let stream_id = initiator
        .open_stream("link")
        .expect("the link stream opens");
    let open = initiator
        .build_open_stream(stream_id, "link")
        .expect("the open frame must build");
    responder
        .process_frame(&open)
        .expect("the open frame must arrive");

    assert_eq!(
        initiator.credit_for(stream_id, CreditDirection::Send),
        None,
        "the link stream carries no credit"
    );

    let block = vec![0x1cu8; MAX_FRAME_PAYLOAD];
    let mut sent = 0usize;
    while sent <= INITIAL_STREAM_CREDIT as usize {
        let frame = initiator
            .build_data_frame(stream_id, &block)
            .expect("the link stream needs no credit");
        responder
            .process_frame(&frame)
            .expect("the link stream takes every frame");
        sent += block.len();
    }
    assert!(
        sent > INITIAL_STREAM_CREDIT as usize,
        "the case must cross one window"
    );
}

/// Fill the send window of one handle and leave one body waiting.
///
/// The writer runs on its own task, because the session writes into a
/// buffer of a fixed size. The call reads every frame of the window. It
/// returns the handle with one body that waits for the credit.
async fn stall_the_send_window(fixture: &mut Fixture, handle: StreamHandle) -> StreamHandle {
    let block = MAX_FRAME_PAYLOAD;
    let frames = INITIAL_STREAM_CREDIT as usize / block;
    let writer = tokio::spawn(async move {
        for _ in 0..=frames {
            handle
                .send(vec![0x11u8; block])
                .await
                .expect("the body must reach the session");
        }
        handle
    });
    let mut read = 0usize;
    while read < frames {
        match fixture.next_event().await {
            MuxEvent::Data { data, .. } => {
                assert_eq!(data.len(), block, "the peer reads a full frame");
                read += 1;
            }
            other => panic!("expected the data of the handle, got {other:?}"),
        }
    }
    // The last body waits in the slot of the session: the window of the
    // peer holds no room for it.
    let handle = tokio::time::timeout(STEP, writer)
        .await
        .expect("the writer must finish")
        .expect("the writer task must not panic");
    let quiet = tokio::time::timeout(
        Duration::from_millis(200),
        read_frame(&mut fixture.peer_stream),
    )
    .await;
    assert!(quiet.is_err(), "the last body must wait for the credit");
    handle
}

/// The credit of the owner passes a body that waits for credit.
///
/// Both ends hold a full window. The Service waits for the credit of
/// the peer, and the peer waits for the credit of the Service. The
/// report of the owner must reach the peer, so the flow moves again.
///
/// Falsification: let `poll_slots` (`src/lib.rs`) skip the control
/// channel of a stream whose body waits. The peer then reads no credit
/// and the case goes RED at the bound.
#[tokio::test]
async fn consumed_credit_passes_a_waiting_body() {
    let mut fixture = Fixture::start().await;
    let handle = fixture.open(PURPOSE).await;
    let stream_id = handle.id;
    assert!(matches!(
        fixture.next_event().await,
        MuxEvent::StreamOpened { .. }
    ));

    let mut handle = stall_the_send_window(&mut fixture, handle).await;

    // The peer fills the window of the Service in its own direction.
    let block = MAX_FRAME_PAYLOAD;
    let frames = INITIAL_STREAM_CREDIT as usize / block;
    for _ in 0..frames {
        fixture.send_data(stream_id, &vec![0x33u8; block]).await;
    }
    assert_eq!(
        fixture
            .peer_session
            .mux()
            .credit_for(stream_id, CreditDirection::Send),
        Some(INITIAL_STREAM_CREDIT - (frames * block) as u32),
        "the peer spent its window"
    );

    // The owner takes one message and reports it. The report must not
    // wait behind the body of the Service.
    match handle_event(&mut handle).await {
        Some(StreamEvent::Data(data)) => assert_eq!(data.len(), block),
        other => panic!("expected the data of the peer, got {other:?}"),
    }
    handle
        .grant_credit(block as u32)
        .await
        .expect("the report must reach the session");

    match fixture.next_event().await {
        MuxEvent::Credit {
            stream_id: id,
            bytes,
        } => {
            assert_eq!(id, stream_id, "the credit names the stream");
            assert_eq!(bytes as usize, block, "the credit carries the bytes");
        }
        other => panic!("expected the credit of the Service, got {other:?}"),
    }
    assert!(
        fixture
            .peer_session
            .mux()
            .credit_for(stream_id, CreditDirection::Send)
            .is_some_and(|left| left as usize >= block),
        "the peer may send again"
    );
}

/// The close of the owner passes a body that waits for credit.
///
/// The peer withholds its credit. The owner closes the stream, and the
/// close reaches the peer at once. The slot of the session leaves its
/// table, so a peer that never grants credit holds no stream.
///
/// Falsification: let `poll_slots` (`src/lib.rs`) skip the control
/// channel of a stream whose body waits. The peer then reads no close
/// and the case goes RED at the bound.
#[tokio::test]
async fn close_passes_a_waiting_body() {
    let mut fixture = Fixture::start().await;
    let handle = fixture.open(PURPOSE).await;
    let stream_id = handle.id;
    assert!(matches!(
        fixture.next_event().await,
        MuxEvent::StreamOpened { .. }
    ));

    let handle = stall_the_send_window(&mut fixture, handle).await;

    handle.close().await;
    match fixture.next_event().await {
        MuxEvent::StreamClosed { stream_id: id } => {
            assert_eq!(id, stream_id, "the close names the stream");
        }
        other => panic!("expected the close of the stream, got {other:?}"),
    }

    // The Session stays open. A new stream still passes it.
    let next = fixture.open(PURPOSE).await;
    assert_ne!(next.id, stream_id, "the second stream takes its own ID");
    match fixture.next_event().await {
        MuxEvent::StreamOpened { stream_id: id, .. } => assert_eq!(id, next.id),
        other => panic!("expected the open of the second stream, got {other:?}"),
    }
}

/// A close that returned is on the wire.
///
/// The owner sends its last body and closes the stream. The Session then
/// ends at once, as a revoke ends it after the last flow of the peer
/// closed. The end of a Session wins over the work of its streams. A
/// frame that still waits in a channel thus never leaves. The peer still reads
/// the last body and the close of the stream before the connection ends.
///
/// Falsification: let `StreamSender::close` (`src/lib.rs`) return right
/// after it queues the close. The Session then ends first, and the peer
/// reads neither frame. Add a delay of 30 ms at the top of the close arm
/// of the session loop. Then send the answer before the flush. The case
/// goes RED again.
#[tokio::test]
async fn a_returned_close_is_on_the_wire() {
    let mut fixture = Fixture::start().await;
    let handle = fixture.open(PURPOSE).await;
    let stream_id = handle.id;
    assert!(matches!(
        fixture.next_event().await,
        MuxEvent::StreamOpened { .. }
    ));

    handle
        .send(b"last".to_vec())
        .await
        .expect("the body must reach the session");
    handle.close().await;
    // The Session ends now, as the cancel of a revoke ends it.
    fixture
        .sessions
        .lock()
        .expect("the table lock must hold")
        .remove(&fixture.peer_id);

    let mut events = Vec::new();
    loop {
        match tokio::time::timeout(STEP, read_frame(&mut fixture.peer_stream)).await {
            Ok(Ok(frame)) => {
                if let Ok(Some(event)) = fixture.peer_session.mux_mut().process_frame(&frame) {
                    events.push(event);
                }
            }
            // The Service ended the connection.
            Ok(Err(_)) => break,
            Err(_) => panic!("the Session must end: {events:?}"),
        }
    }
    assert!(
        matches!(
            events.as_slice(),
            [
                MuxEvent::Data { stream_id: data_id, data },
                MuxEvent::StreamClosed { stream_id: closed_id },
            ] if *data_id == stream_id && data == b"last" && *closed_id == stream_id
        ),
        "the peer reads the last body and the close before the end: {events:?}"
    );
}

/// A close waits for its frame, also behind a full connection.
///
/// The connection holds less than one record, and the peer reads
/// nothing for a while. The write of the close frame then waits. The
/// close of the owner also watches the drop of the slot. It must still
/// wait until the frame left.
///
/// Falsification: drop the control end before the write in
/// `close_handed_stream` (`src/lib.rs`). The close then returns while
/// its frame waits, and the first assertion goes RED.
#[tokio::test]
async fn a_close_waits_for_its_frame_behind_a_full_connection() {
    let mut fixture = Fixture::start_with(FULL_DUPLEX_SIZE).await;
    // The open frame also waits for a read of the peer. The case
    // therefore reads that frame while the command waits.
    let commands = fixture.commands.clone();
    let opening = async move {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        commands
            .send(SessionCmd::OpenStream {
                purpose: PURPOSE.to_string(),
                reply: reply_tx,
            })
            .await
            .expect("the command must reach the session");
        tokio::time::timeout(STEP, reply_rx)
            .await
            .expect("the session must answer inside the bound")
            .expect("the reply channel must stay")
            .expect("the stream must open")
    };
    let (handle, opened) = tokio::join!(opening, fixture.next_event());
    let stream_id = handle.id;
    assert!(
        matches!(opened, MuxEvent::StreamOpened { stream_id: id, .. } if id == stream_id),
        "the peer reads the open of the stream: {opened:?}"
    );

    let closing = tokio::spawn(async move { handle.close().await });
    tokio::time::sleep(READ_PAUSE).await;
    assert!(
        !closing.is_finished(),
        "the close must wait while its frame waits for the peer"
    );

    match fixture.next_event().await {
        MuxEvent::StreamClosed { stream_id: id } => {
            assert_eq!(id, stream_id, "the close names the stream");
        }
        other => panic!("expected the close of the stream, got {other:?}"),
    }
    tokio::time::timeout(STEP, closing)
        .await
        .expect("the close must return after its frame left")
        .expect("the close task must finish");
}

/// Many small frames of an honest peer keep the Session.
///
/// The queue of the owner holds a bounded number of frames. The charge
/// of one frame bounds the frames of one window at the same number. A
/// peer that keeps its credit therefore never fills that queue, and the
/// Session stays open. The flow moves again when the owner reports the
/// messages that it took.
///
/// Falsification: let `data_charge` (`lptr-secure/src/mux.rs`) return
/// the length alone. The peer then sends more frames than the queue
/// holds, the frame count assertion goes RED, and the Session closes.
#[tokio::test]
async fn many_small_frames_keep_the_session() {
    let mut fixture = Fixture::start().await;
    let mut handle = fixture.open(PURPOSE).await;
    let stream_id = handle.id;
    assert!(matches!(
        fixture.next_event().await,
        MuxEvent::StreamOpened { .. }
    ));

    // The peer sends the smallest frames until its own credit refuses
    // one. The bound of the loop is one frame over the queue of the
    // owner. A peer without the charge therefore overruns that queue.
    let mut sent = 0usize;
    while sent <= STREAM_INBOUND_DEPTH {
        if !fixture.try_send_data(stream_id, b"x").await {
            break;
        }
        sent += 1;
    }
    assert_eq!(
        sent, STREAM_INBOUND_DEPTH,
        "the window must bound the frames at the depth of the queue"
    );

    // The owner takes every message and reports each one.
    for index in 0..sent {
        match handle_event(&mut handle).await {
            Some(StreamEvent::Data(data)) => {
                assert_eq!(data, b"x", "the message {index} must arrive unchanged");
            }
            other => panic!("expected the message {index} of the peer, got {other:?}"),
        }
        handle
            .grant_credit(1)
            .await
            .expect("the report must reach the session");
    }

    // The credit of the peer grows again, so the flow moves.
    while fixture
        .peer_session
        .mux()
        .credit_for(stream_id, CreditDirection::Send)
        .is_some_and(|left| left == 0)
    {
        match fixture.next_event().await {
            MuxEvent::Credit { stream_id: id, .. } => assert_eq!(id, stream_id),
            other => panic!("expected the credit of the Service, got {other:?}"),
        }
    }
    assert!(
        fixture.try_send_data(stream_id, b"y").await,
        "the peer must send again after the reports"
    );
    match handle_event(&mut handle).await {
        Some(StreamEvent::Data(data)) => assert_eq!(data, b"y"),
        other => panic!("expected the next message of the peer, got {other:?}"),
    }

    // The Session never closed under the flood.
    assert!(
        fixture
            .sessions
            .lock()
            .expect("the table lock must hold")
            .get(&fixture.peer_id)
            .is_some(),
        "the Session must stay open"
    );
}

/// A busy stream starves no other stream of the Session.
///
/// Two owners write as fast as their credit allows. The case waits
/// until both owners have work in their channels. The session then
/// serves them in turn, so the peer reads the bodies of both streams.
/// One stream therefore never holds the whole Session.
///
/// Falsification: let `next_stream_message` (`src/lib.rs`) always start
/// at the first stream of the table. One stream then takes nearly every
/// turn and the share assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_stream_starves_no_other_stream() {
    /// The bodies that each owner writes.
    const BODIES: usize = 256;
    /// The size of one body.
    const BLOCK: usize = 4096;
    /// The bodies that each owner writes before the count starts.
    const READY: usize = 8;
    /// The frames that the peer reads before the count starts.
    ///
    /// The buffer of the connection holds the first frames of the
    /// session, and one owner can fill it alone. The count starts after
    /// those frames leave the buffer.
    const WARMUP: usize = DUPLEX_SIZE / BLOCK;
    /// The frames that the peer reads for the count.
    const SAMPLE: usize = 128;
    /// The smallest share of one stream in the sample.
    const SHARE: usize = SAMPLE / 4;
    /// The longest run of one stream in the sample.
    ///
    /// The session serves the two streams in turn, so the run stays at
    /// one frame while both owners hold work. The bound leaves room for
    /// a host that holds one owner for a moment.
    const RUN_LIMIT: usize = 8;

    let mut fixture = Fixture::start().await;
    let first = fixture.open(PURPOSE).await;
    let second = fixture.open(PURPOSE).await;
    let (first_id, second_id) = (first.id, second.id);
    for _ in 0..2 {
        match fixture.next_event().await {
            MuxEvent::StreamOpened { stream_id, .. } => {
                assert!(stream_id == first_id || stream_id == second_id);
            }
            other => panic!("expected the open of a stream, got {other:?}"),
        }
    }

    let mut writers = Vec::new();
    let mut counts = Vec::new();
    for (handle, byte) in [(first, 0xaau8), (second, 0xbbu8)] {
        let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        counts.push(Arc::clone(&written));
        writers.push(tokio::spawn(async move {
            for _ in 0..BODIES {
                if handle.send(vec![byte; BLOCK]).await.is_err() {
                    break;
                }
                written.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            handle
        }));
    }

    // Both owners must hold work before the count starts. A host under
    // load starts one task later than the other, and that delay is no
    // part of this case.
    let ready = tokio::time::timeout(STEP, async {
        loop {
            if counts
                .iter()
                .all(|count| count.load(std::sync::atomic::Ordering::SeqCst) >= READY)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(ready.is_ok(), "both owners must reach their first bodies");

    // The frames of the buffer come from the owner that started first.
    // They are no part of the count.
    for _ in 0..WARMUP {
        tokio::time::sleep(Duration::from_millis(1)).await;
        match fixture.next_event().await {
            MuxEvent::Data { .. } => {}
            other => panic!("expected the data of an owner, got {other:?}"),
        }
    }

    let mut from_first = 0usize;
    let mut from_second = 0usize;
    let mut run = 0usize;
    let mut longest_run = 0usize;
    let mut last: Option<u32> = None;
    while from_first + from_second < SAMPLE {
        // The peer reads slowly. The buffer of the connection therefore
        // stays full, and both owners hold work at every turn of the
        // session.
        tokio::time::sleep(Duration::from_millis(1)).await;
        match fixture.next_event().await {
            MuxEvent::Data { stream_id, data } => {
                assert_eq!(data.len(), BLOCK, "the peer reads a whole body");
                if stream_id == first_id {
                    from_first += 1;
                } else {
                    assert_eq!(stream_id, second_id, "the frame names one of the streams");
                    from_second += 1;
                }
                run = if last == Some(stream_id) { run + 1 } else { 1 };
                last = Some(stream_id);
                longest_run = longest_run.max(run);
            }
            other => panic!("expected the data of an owner, got {other:?}"),
        }
    }
    assert!(
        from_first >= SHARE && from_second >= SHARE,
        "each stream must keep its turn: {from_first} and {from_second} of {SAMPLE}"
    );
    assert!(
        longest_run <= RUN_LIMIT,
        "no stream may hold {longest_run} turns in a row of {SAMPLE}"
    );

    for writer in writers {
        writer.abort();
    }
}

/// A Controller that reads no credit holds the Target at one window.
///
/// The command writes sixteen windows of output. The Controller reads
/// every frame and gives no credit back. The Target therefore sends one
/// window and stops, and the command blocks on its pipe.
///
/// Falsification: let `build_data_frame` of the mux
/// (`lptr-secure/src/mux.rs`) skip the send credit. Also let
/// `read_holder` (`src/process/terminal.rs`) read the holder without the
/// credit of its window. The Target then sends past one window and the
/// case goes RED. The mux alone holds the wire at one window, so either
/// mutation alone leaves the case GREEN.
#[tokio::test]
async fn slow_consumer_holds_target_at_one_mib() {
    let mut fixture = ExecFixture::start().await;
    // The Controller reads the frames and grants nothing.
    fixture.auto_credit = false;
    let stream_id = fixture.open_exec().await;
    fixture
        .start_command(stream_id, "head -c 16777216 /dev/zero; echo done 1>&2")
        .await;

    let mut received = 0usize;
    let mut started = false;
    while let Some(message) = fixture
        .try_next_message(stream_id, Duration::from_millis(500))
        .await
    {
        match message {
            SessionMsg::ExecStarted { .. } => started = true,
            SessionMsg::ExecOutput { data, .. } => received += data.len(),
            other => panic!("the Target must send no {}", other.kind()),
        }
    }
    assert!(started, "the Target must report the start of the command");
    assert!(
        received <= INITIAL_STREAM_CREDIT as usize,
        "the Target must hold at most one window: {received} bytes"
    );
    assert!(
        received + 64 * 1024 >= INITIAL_STREAM_CREDIT as usize,
        "the Target must spend its whole window: {received} bytes"
    );
    // The command still stands: it waits on its pipe, and the registry
    // holds its entry.
    assert_eq!(
        fixture.daemon.processes().row_count(),
        1,
        "the command must wait on its pipe"
    );
}

/// The credit of the Controller starts the output again.
///
/// The Controller holds the Target at one window, then gives the credit
/// of the bytes that it took. Every byte of the command then arrives,
/// and the exit status follows.
///
/// Falsification: drop the `window.give` call of the credit arm of the
/// relay (`src/process/terminal.rs`). The output then stays at one
/// window and the case goes RED.
#[tokio::test]
async fn credit_refill_resumes_output() {
    /// The output of the command: sixteen windows.
    const TOTAL: usize = 16 * 1024 * 1024;

    let mut fixture = ExecFixture::start().await;
    fixture.auto_credit = false;
    let stream_id = fixture.open_exec().await;
    fixture
        .start_command(stream_id, &format!("head -c {TOTAL} /dev/zero; exit 5"))
        .await;

    let mut received = 0usize;
    let mut code = None;
    let mut stalled = 0usize;
    loop {
        let Some(message) = fixture
            .try_next_message(stream_id, Duration::from_millis(500))
            .await
        else {
            // The window of the Target is empty. The Controller takes
            // the bytes and gives the credit back.
            assert!(
                received > stalled,
                "the Target must send more after each refill"
            );
            stalled = received;
            if received >= TOTAL {
                break;
            }
            let taken = u32::try_from(received).unwrap_or(u32::MAX);
            fixture.grant_credit(stream_id, taken).await;
            continue;
        };
        match message {
            SessionMsg::ExecStarted { .. } => {}
            SessionMsg::ExecOutput { data, .. } => received += data.len(),
            SessionMsg::ExecExit { code: end, .. } => {
                code = end;
                break;
            }
            other => panic!("the Target must send no {}", other.kind()),
        }
    }
    assert_eq!(received, TOTAL, "every byte of the command must arrive");
    assert_eq!(code, Some(5), "the exit code follows the output");
}

/// Small frames refill the window, and the stall still holds one window.
///
/// Every small frame of the Target costs the charge of a frame on the
/// wire. That charge is larger than the pipe read behind it. The
/// grant of the Controller therefore returns more bytes than the
/// reader of the Target took. The window of the Target stops at its
/// first size. The stall that follows holds one window and no more.
///
/// The case runs in three phases. The Controller refills every small
/// frame. It then reads to the stall, so the Target holds no credit
/// and no grant is on the wire. It grants one window there and counts
/// the bytes of the stall that follows.
///
/// Falsification: let `build_data_frame` of the mux
/// (`lptr-secure/src/mux.rs`) skip the send credit. Also let
/// `read_holder` (`src/process/terminal.rs`) read the holder without the
/// credit of its window. The stall then passes one window and the case
/// goes RED. A window of the relay without its ceiling leaves the case
/// GREEN. The mux of the Session bounds the wire in the same run. This
/// case therefore reads the flow, and
/// `lptr-cap-terminal::spawn::the_credit_window_never_passes_its_first_size`
/// reads the window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn small_frames_refill_then_stall_holds_one_window() {
    /// How many small frames the Controller refills.
    const SMALL_FRAMES: usize = 40;
    /// The largest block that counts as a small frame.
    const SMALL_BYTES: usize = 64;

    let mut fixture = ExecFixture::start().await;
    let stream_id = fixture.open_exec().await;
    // The command writes small lines, then a long block of bytes.
    fixture
        .start_command(
            stream_id,
            &format!(
                "i=0; while [ $i -lt {SMALL_FRAMES} ]; do echo x; sleep 0.02; i=$((i+1)); done; \
                 head -c 16777216 /dev/zero"
            ),
        )
        .await;

    // The Controller gives the credit of every small frame back.
    let mut small = 0usize;
    while small < SMALL_FRAMES {
        let Some(message) = fixture
            .try_next_message(stream_id, Duration::from_secs(10))
            .await
        else {
            break;
        };
        match message {
            SessionMsg::ExecStarted { .. } => {}
            SessionMsg::ExecOutput { data, .. } if data.len() <= SMALL_BYTES => {
                small += 1;
            }
            SessionMsg::ExecOutput { .. } => break,
            other => panic!("the Target must send no {}", other.kind()),
        }
    }
    assert!(
        small >= SMALL_FRAMES / 2,
        "the command must write its small frames: {small}"
    );

    // The Controller stops the credit and reads to the stall. Every
    // grant of the first phase arrives and the Target spends it. The
    // window of the Target is empty after this loop, and no grant of
    // the Controller stands on the wire.
    fixture.auto_credit = false;
    while let Some(message) = fixture
        .try_next_message(stream_id, Duration::from_millis(500))
        .await
    {
        match message {
            SessionMsg::ExecOutput { .. } => continue,
            other => panic!("the Target must send no {}", other.kind()),
        }
    }

    // The Controller grants one window and counts the bytes of the
    // stall that follows. The Target held nothing before the grant, so
    // this count reads that one window alone.
    fixture.grant_credit(stream_id, INITIAL_STREAM_CREDIT).await;
    let mut received = 0usize;
    while let Some(message) = fixture
        .try_next_message(stream_id, Duration::from_millis(500))
        .await
    {
        match message {
            SessionMsg::ExecOutput { data, .. } => received += data.len(),
            other => panic!("the Target must send no {}", other.kind()),
        }
    }
    assert!(
        received <= INITIAL_STREAM_CREDIT as usize,
        "the stall must hold one window: {received} bytes"
    );
    assert!(
        received + 64 * 1024 >= INITIAL_STREAM_CREDIT as usize,
        "the Target must spend the whole window of the refill: {received} bytes"
    );

    // The command still stands, and the flow moves at the next credit.
    assert_eq!(
        fixture.daemon.processes().row_count(),
        1,
        "the command must wait on its pipe"
    );
    fixture
        .grant_credit(stream_id, u32::try_from(received).unwrap_or(u32::MAX))
        .await;
    let more = fixture
        .try_next_message(stream_id, Duration::from_secs(10))
        .await;
    assert!(
        matches!(more, Some(SessionMsg::ExecOutput { .. })),
        "the credit must start the output again: {more:?}"
    );

    // The Controller reads to the next stall. The Target then holds
    // no credit, and its Session writes nothing. The close below
    // therefore reaches the Target at once.
    while fixture
        .try_next_message(stream_id, Duration::from_millis(500))
        .await
        .is_some()
    {}

    // The case ends its command before it returns.
    let frame = fixture
        .session
        .mux()
        .build_close_stream(stream_id)
        .expect("the close frame must build");
    fixture.session.mux_mut().close_stream(stream_id);
    lptr_secure::session::write_frame(&mut fixture.stream, &frame)
        .await
        .expect("the close must reach the Target");
    assert!(
        fixture.registry_empty_within(Duration::from_secs(10)).await,
        "the entry must leave the registry"
    );
}

// ---------------------------------------------------------------------------
// The Controller end: a slow client of the local socket
// ---------------------------------------------------------------------------

/// The bytes of one output message of the Target end.
///
/// The value stays under the block limit of the exec messages, so one
/// message crosses one frame.
const OUTPUT_BLOCK: usize = 32_000;

/// How long one drain of the Controller waits for a frame.
const DRAIN_WINDOW: Duration = Duration::from_millis(300);

/// One Controller with a raw Target and one client of the local socket.
///
/// The Service under test runs the exec relay. The Target end is a raw
/// peer that the case drives frame by frame. The client of the local
/// socket sends the request and then reads at the ask of the case.
struct ControllerFixture {
    /// The Service under test.
    daemon: Arc<lptr_daemon::Daemon>,
    /// The Device of the Target.
    peer_id: DeviceId,
    /// The stream of the Target.
    stream: client::TlsStream<tokio::io::DuplexStream>,
    /// The session record of the Target, with its mux.
    session: Session,
    /// The client of the local socket.
    client: tokio::net::UnixStream,
    /// Whether the Target read a close of the exec stream.
    closed: bool,
    /// The data directory of the Service.
    _dir: tempfile::TempDir,
}

impl ControllerFixture {
    /// Start a Controller with one open Session to a raw Target.
    async fn start() -> Self {
        let dir = tempfile::TempDir::new().expect("the data directory must exist");
        lptr_daemon::ipc_server::ensure_dir_permissions(dir.path())
            .expect("the data directory permissions must apply");
        let daemon = Arc::new(
            lptr_daemon::Daemon::start(dir.path().to_path_buf()).expect("the service must start"),
        );
        let peer = Party::new();
        common::seed_trust(daemon.trust_store(), peer.record("target"));

        let configs = lptr_secure::ServerConfigs::new(
            daemon.identity().signer(),
            Arc::new(lptr_daemon::TrustPeerLookup::new(Arc::clone(
                daemon.trust_store(),
            ))),
            Arc::new(lptr_daemon::TrustLinkGate::new(Arc::clone(
                daemon.link_manager(),
            ))),
        )
        .expect("the listener configurations must build");

        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        let config = lptr_secure::client_config(
            peer.signer(),
            lptr_secure::ClientPolicy::Target(daemon.identity().device_id().clone()),
        )
        .expect("the dialer configuration must build");
        let (local, remote) = tokio::join!(
            lptr_secure::accept(server_io, &configs),
            lptr_secure::connect(client_io, config, lptr_secure::DialKind::Linked),
        );
        let (stream, outcome) = local.expect("the Service must admit the Target");
        let (peer_stream, _) = remote.expect("the dial must complete");
        let session = Session::new(outcome.peer_device_id().clone(), outcome.mode(), false);
        daemon
            .admit_session(stream, outcome, session)
            .await
            .expect("the Service must admit the session");

        // The client of the local socket, with the connection open.
        let socket = dir.path().join("relay.sock");
        let listener = tokio::net::UnixListener::bind(&socket).expect("the socket must bind");
        // SAFETY: `getuid` reads the real user of this process. It
        // takes no argument and touches no memory.
        let uid = unsafe { libc::getuid() };
        let server = lptr_daemon::ipc_server::IpcServer::new(Arc::clone(&daemon), uid);
        let client = tokio::net::UnixStream::connect(&socket)
            .await
            .expect("the client must connect");
        let (accepted, _) = listener.accept().await.expect("the Service must accept");
        server.handle_connection(accepted).await;

        // The Target dialed, so it is the initiator of its own mux.
        let session = Session::new(
            daemon.identity().device_id().clone(),
            SessionMode::Linked,
            true,
        );
        Self {
            daemon,
            peer_id: peer.device_id(),
            stream: peer_stream,
            session,
            client,
            closed: false,
            _dir: dir,
        }
    }

    /// Send one exec request on the client connection.
    async fn send_request(&mut self, command: &str) {
        let params = lptr_ipc::encode_body(&lptr_ipc::TerminalExecParams {
            point: self.peer_id.full(),
            words: vec![command.to_string()],
            cwd: None,
            session: None,
            run_async: false,
            network: None,
        })
        .expect("the parameters must encode");
        lptr_ipc::write_msg(
            &mut self.client,
            &lptr_ipc::ClientMsg::Request {
                v: lptr_ipc::PROTOCOL_VERSION,
                cmd: lptr_ipc::CMD_TERMINAL_EXEC.to_string(),
                params,
            },
        )
        .await
        .expect("the request must go out");
    }

    /// Read one frame of the Service and take its event.
    async fn next_event(&mut self) -> MuxEvent {
        loop {
            let frame = tokio::time::timeout(STEP, read_frame(&mut self.stream))
                .await
                .expect("a frame must arrive inside the bound")
                .expect("the frame must read");
            if let Some(event) = self
                .session
                .mux_mut()
                .process_frame(&frame)
                .expect("the frame of the Service must be valid")
            {
                return event;
            }
        }
    }

    /// Send one body on a stream, inside the credit of the Target.
    async fn send_body(&mut self, stream_id: u32, body: &[u8]) {
        let frame = self
            .session
            .mux_mut()
            .build_data_frame(stream_id, body)
            .expect("the data frame must build");
        write_frame(&mut self.stream, &frame)
            .await
            .expect("the frame must reach the Service");
    }

    /// Read the open of the exec stream and admit it.
    async fn admit_exec_stream(&mut self) -> u32 {
        match self.next_event().await {
            MuxEvent::StreamOpened { stream_id, purpose } => {
                assert_eq!(purpose, PURPOSE, "the Service opens the exec stream");
                let body = lptr_daemon::encode_stream_msg(&lptr_daemon::StreamMsg::admit())
                    .expect("the answer of the gate must encode");
                self.send_body(stream_id, &body).await;
                stream_id
            }
            other => panic!("expected the open of the exec stream, got {other:?}"),
        }
    }

    /// Read one exec message of the Service.
    async fn next_exec_message(&mut self, stream_id: u32) -> SessionMsg {
        loop {
            match self.next_event().await {
                MuxEvent::Data {
                    stream_id: id,
                    data,
                } if id == stream_id => {
                    return lptr_cap_terminal::session_msg::decode(&data)
                        .expect("the message must decode");
                }
                // The credit of the Service carries no message.
                MuxEvent::Credit { .. } => continue,
                other => panic!("expected a message of the Service, got {other:?}"),
            }
        }
    }

    /// Send one exec message to the Service.
    async fn send_exec_message(&mut self, stream_id: u32, message: &SessionMsg) {
        let body =
            lptr_cap_terminal::session_msg::encode(message).expect("the message must encode");
        self.send_body(stream_id, &body).await;
    }

    /// Send output blocks until the credit of the Target runs out.
    ///
    /// The call returns the bytes that left the Target.
    async fn send_until_the_credit_runs_out(&mut self, stream_id: u32) -> usize {
        let mut sent = 0usize;
        loop {
            let message = SessionMsg::ExecOutput {
                fd: 1,
                data: vec![7u8; OUTPUT_BLOCK],
            };
            let body =
                lptr_cap_terminal::session_msg::encode(&message).expect("the message must encode");
            let Ok(frame) = self.session.mux_mut().build_data_frame(stream_id, &body) else {
                return sent;
            };
            write_frame(&mut self.stream, &frame)
                .await
                .expect("the frame must reach the Service");
            sent += OUTPUT_BLOCK;
        }
    }

    /// Read the frames of the Service until the bound passes.
    ///
    /// A close of the stream, and an end of the connection, both end
    /// the case. Every other frame of the Service raises the credit of
    /// the Target through its mux.
    async fn drain_for(&mut self, bound: Duration) {
        let deadline = tokio::time::Instant::now() + bound;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return;
            }
            let Ok(frame) = tokio::time::timeout(left, read_frame(&mut self.stream)).await else {
                return;
            };
            let frame = frame.expect("the Service must hold the connection of a slow client");
            let event = self
                .session
                .mux_mut()
                .process_frame(&frame)
                .expect("the frame of the Service must be valid");
            if let Some(MuxEvent::StreamClosed { stream_id }) = event {
                self.closed = true;
                panic!("the Service closed the stream {stream_id}");
            }
        }
    }

    /// The credit that the Target may still spend on one stream.
    fn send_credit(&self, stream_id: u32) -> u32 {
        self.session
            .mux()
            .credit_for(stream_id, CreditDirection::Send)
            .expect("the exec stream must carry credit")
    }

    /// Read one message of the client connection.
    async fn read_client(&mut self) -> lptr_ipc::ServerMsg {
        tokio::time::timeout(STEP, lptr_ipc::read_msg(&mut self.client))
            .await
            .expect("the message must arrive inside the bound")
            .expect("the message must read")
    }

    /// Whether the Session of the Target still stands.
    fn session_stands(&self) -> bool {
        self.daemon
            .sessions()
            .lock()
            .expect("the table lock must hold")
            .get(&self.peer_id)
            .is_some()
    }
}

/// The log of the Controller holds no command text and no output.
///
/// The Controller relays the command and its output. No line of its
/// debug log carries one byte of either.
///
/// Falsification: write the command text of `handle_terminal_exec_flow`
/// (`src/ipc_server.rs`) into a `tracing::debug!` line. The scan then
/// finds the marker and the case goes RED.
#[tokio::test]
async fn the_controller_log_holds_no_command_text() {
    /// The marker that stands for the command and its output.
    const MARKER: &str = "MARKER-7f3a";

    let sink = Arc::new(Mutex::new(Vec::<u8>::new()));
    let writer = Arc::clone(&sink);
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new("debug"))
        .with_writer(move || LogWriter(Arc::clone(&writer)))
        .with_ansi(false)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);

    let mut fixture = ControllerFixture::start().await;
    fixture.send_request(&format!("echo {MARKER}")).await;
    let stream_id = fixture.admit_exec_stream().await;
    match fixture.next_exec_message(stream_id).await {
        SessionMsg::ExecStart { words, .. } => {
            assert_eq!(
                words,
                vec![format!("echo {MARKER}")],
                "the command reaches the Target"
            );
        }
        other => panic!("the Service must send the start, got {}", other.kind()),
    }
    // The Target answers in the order of the protocol: the start of the
    // child comes before its output.
    fixture
        .send_exec_message(
            stream_id,
            &SessionMsg::ExecStarted {
                id: "abcd1234".to_string(),
                handle: None,
            },
        )
        .await;
    fixture
        .send_exec_message(
            stream_id,
            &SessionMsg::ExecOutput {
                fd: 1,
                data: format!("{MARKER}\n").into_bytes(),
            },
        )
        .await;
    fixture.drain_for(Duration::from_millis(200)).await;

    drop(guard);
    let log =
        String::from_utf8_lossy(&sink.lock().unwrap_or_else(|held| held.into_inner())).into_owned();
    assert!(
        !log.contains(MARKER),
        "no line of the Controller holds the command or its output: {log}"
    );
}

/// A writer that keeps every byte of the captured log.
struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(|held| held.into_inner())
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The answer of the gate gives its credit back to the Target.
///
/// The Target spends credit on the answer of its own gate. The
/// Controller reads that answer and returns the credit at once, so the
/// command starts with the whole window.
///
/// Falsification: drop the `grant_credit` call after the decode of the
/// answer in `handle_terminal_exec_flow` (`src/ipc_server.rs`). The
/// window of the Target then stays one charge short and the case goes
/// RED.
#[tokio::test]
async fn the_gate_answer_gives_its_credit_back() {
    let mut fixture = ControllerFixture::start().await;
    fixture.send_request("true").await;

    let stream_id = fixture.admit_exec_stream().await;
    let spent = INITIAL_STREAM_CREDIT - fixture.send_credit(stream_id);
    assert!(spent > 0, "the answer of the gate spends credit");

    // The Controller returns that credit, and it then sends the start
    // message of the command.
    let mut returned = 0u32;
    loop {
        match fixture.next_event().await {
            MuxEvent::Credit {
                stream_id: id,
                bytes,
            } if id == stream_id => returned += bytes,
            MuxEvent::Data {
                stream_id: id,
                data,
            } if id == stream_id => {
                match lptr_cap_terminal::session_msg::decode(&data)
                    .expect("the message must decode")
                {
                    SessionMsg::ExecStart { .. } => break,
                    other => panic!("the Service must send the start, got {}", other.kind()),
                }
            }
            other => panic!("unexpected event of the Service: {other:?}"),
        }
    }
    assert_eq!(returned, spent, "the credit of the answer comes back whole");
    assert_eq!(
        fixture.send_credit(stream_id),
        INITIAL_STREAM_CREDIT,
        "the command starts with the whole window"
    );
}

/// A client that reads nothing holds the credit of the Target.
///
/// The client of the local socket sends the request and then reads
/// nothing. The Service writes the updates into that connection and
/// gives the credit of each message back after its write. The write
/// buffer of the client fills, so the writes wait and the credit stops.
/// The Target then spends its window and waits. The Service closes
/// neither the stream nor the Session. The client reads again, the
/// waiting writes pass, and the credit reaches the Target again.
///
/// Falsification: write the updates of `relay_exec`
/// (`src/ipc_server.rs`) with `timed_write_msg`. The Service then
/// closes the stream of the slow client at its write bound, and the
/// case goes RED. Drop the `grant_credit` call of the output arm. The
/// output then never starts again, and the last step goes RED.
#[tokio::test]
async fn slow_ipc_client_withholds_credit() {
    /// The rounds that a stalled credit needs to stop.
    const ROUND_LIMIT: usize = 64;
    /// The messages that the client reads when it wakes up.
    const READ_BACK: usize = 12;

    let mut fixture = ControllerFixture::start().await;
    fixture.send_request("true").await;

    let stream_id = fixture.admit_exec_stream().await;
    match fixture.next_exec_message(stream_id).await {
        SessionMsg::ExecStart { words, .. } => {
            assert_eq!(
                words,
                vec!["true".to_string()],
                "the command reaches the Target"
            );
        }
        other => panic!("the Service must send the start, got {}", other.kind()),
    }
    fixture
        .send_exec_message(
            stream_id,
            &SessionMsg::ExecStarted {
                id: "abcd1234".to_string(),
                handle: None,
            },
        )
        .await;

    // The Target writes while the client reads nothing. Each round
    // takes the credit that the Service gave back and spends it.
    let mut sent = 0usize;
    let mut rounds = 0usize;
    loop {
        let round = fixture.send_until_the_credit_runs_out(stream_id).await;
        sent += round;
        if round == 0 {
            break;
        }
        rounds += 1;
        assert!(
            rounds < ROUND_LIMIT,
            "the credit must stop while the client reads nothing: {sent} bytes"
        );
        fixture.drain_for(DRAIN_WINDOW).await;
    }
    assert!(
        sent >= INITIAL_STREAM_CREDIT as usize - 4 * OUTPUT_BLOCK,
        "the Target must spend its whole window: {sent} bytes"
    );
    let left = fixture.send_credit(stream_id);
    assert!(
        left < OUTPUT_BLOCK as u32,
        "the window of the Target must hold less than one block: {left} bytes"
    );
    assert!(
        !fixture.closed,
        "the Service must close no stream of a slow client"
    );
    assert!(
        fixture.session_stands(),
        "the Service must keep the Session of a slow client"
    );
    assert_eq!(
        fixture.daemon.processes().row_count(),
        0,
        "the Controller runs no process of its own"
    );

    // The stall stands past the write bound of a one-reply command. A
    // reply stream carries no such bound.
    let hold = Duration::from_secs(lptr_daemon::ipc_server::WRITE_STALL_TIMEOUT_SECS + 2);
    fixture.drain_for(hold).await;
    assert!(
        !fixture.closed,
        "the Service must close no stream of a slow client"
    );
    assert!(
        fixture.session_stands(),
        "the Service must keep the Session of a slow client"
    );

    // The client reads again. The writes that waited then pass, and the
    // credit of those messages reaches the Target.
    match fixture.read_client().await {
        lptr_ipc::ServerMsg::Update { body } => {
            match lptr_ipc::decode_body::<lptr_ipc::TerminalExecUpdate>(&body)
                .expect("the update must decode")
            {
                lptr_ipc::TerminalExecUpdate::Started { .. } => {}
                other => panic!("the first update must report the start, got {other:?}"),
            }
        }
        other => panic!("the client must read an update, got {other:?}"),
    }
    let mut read = 0usize;
    while read < READ_BACK {
        match fixture.read_client().await {
            lptr_ipc::ServerMsg::Update { body } => {
                match lptr_ipc::decode_body::<lptr_ipc::TerminalExecUpdate>(&body)
                    .expect("the update must decode")
                {
                    lptr_ipc::TerminalExecUpdate::Output { data, .. } => {
                        assert_eq!(data.len(), OUTPUT_BLOCK, "the block crosses unchanged");
                        read += 1;
                    }
                    other => panic!("the update must carry output, got {other:?}"),
                }
            }
            other => panic!("the client must read an update, got {other:?}"),
        }
    }

    fixture.drain_for(DRAIN_WINDOW).await;
    let resumed = fixture.send_until_the_credit_runs_out(stream_id).await;
    assert!(
        resumed > 0,
        "the credit must reach the Target after the client reads"
    );
    assert!(
        !fixture.closed,
        "the Service must close no stream of a slow client"
    );
    assert!(
        fixture.session_stands(),
        "the Service must keep the Session of a slow client"
    );
}
