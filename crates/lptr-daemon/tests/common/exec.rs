//! A Target that serves one exec, with a Controller that drives it.
//!
//! The Target is a real Service: it holds the trust store, the stream
//! gate, the provider registry, and the process registry. Its session
//! holder runs in this process and serves the data directory of the
//! Service. The Controller end of the Session is a raw peer that the
//! case drives frame by frame, with the messages of the session
//! protocol. Each command runs as an exec child without a session.

#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use lptr_cap_terminal::session_msg::{self, FD_STDERR, SessionMsg};
use lptr_daemon::{Daemon, StreamMsg, decode_stream_msg};
use lptr_identity::DeviceId;
use lptr_secure::SessionMode;
use lptr_secure::mux::{CreditDirection, MuxEvent};
use lptr_secure::session::{Session, read_frame, write_frame};
use lptr_trust::store::{ControlGrant, PeerRecord};
use tokio::io::duplex;
use tokio_rustls::client;

use super::{Party, seed_trust};

/// The buffer size of the in-memory connection.
pub const DUPLEX_SIZE: usize = 256 * 1024;

/// The bound of one step of a case.
pub const STEP: Duration = Duration::from_secs(20);

/// The purpose of the exec stream.
pub const TERMINAL: &str = "terminal";

/// One Target with one Controller that holds a grant on it.
pub struct ExecFixture {
    /// The Service under test.
    pub daemon: Arc<Daemon>,
    /// The Device of the Controller.
    pub peer: Party,
    /// The stream of the Controller.
    pub stream: client::TlsStream<tokio::io::DuplexStream>,
    /// The session record of the Controller, with its mux.
    pub session: Session,
    /// The messages of a stream that the read of another stream took.
    ///
    /// Two commands of one Session interleave their messages on the
    /// wire. The reader of one stream therefore keeps the messages of
    /// the other stream.
    pending: std::collections::HashMap<u32, std::collections::VecDeque<SessionMsg>>,
    /// The streams that the Target closed.
    closed: std::collections::HashSet<u32>,
    /// Whether every read gives the credit of its message back.
    ///
    /// A case of the flow control turns this off, so the window of the
    /// Target runs out.
    pub auto_credit: bool,
    /// Whether the Session of the Target refreshed its traffic keys.
    ///
    /// The value stands only for a Target that holds the flush of a
    /// key update.
    refreshed: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// The stop of the session holder of the Target.
    holder_stop: Option<tokio::sync::oneshot::Sender<()>>,
    /// The data directory of the Service.
    _dir: tempfile::TempDir,
}

impl Drop for ExecFixture {
    fn drop(&mut self) {
        // The holder closes every pty and ends each child of a stream.
        if let Some(stop) = self.holder_stop.take() {
            let _ = stop.send(());
        }
    }
}

/// Run the session holder of a data directory in this process.
///
/// The call returns once the socket of the holder exists. The holder
/// serves until the answer drops or sends.
pub async fn start_holder(data_dir: &std::path::Path) -> tokio::sync::oneshot::Sender<()> {
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let holder_dir = data_dir.to_path_buf();
    tokio::spawn(async move {
        let _ = lptr_cap_terminal::holder::serve_until(&holder_dir, async {
            let _ = stopped.await;
        })
        .await;
    });
    let socket = lptr_cap_terminal::holder::socket::socket_path(data_dir);
    let deadline = std::time::Instant::now() + STEP;
    while !socket.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "the holder must bind its socket"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop
}

/// The start message of one command without a session.
///
/// The relay of the Target sets the Controller field, so the message
/// carries none.
pub fn exec_start(words: Vec<String>, cwd: Option<String>) -> SessionMsg {
    SessionMsg::ExecStart {
        session: None,
        run_async: false,
        words,
        cwd,
        controller: None,
    }
}

impl ExecFixture {
    /// Start a Target and one linked Session of a granted Controller.
    pub async fn start() -> Self {
        Self::start_with_policy(None).await
    }

    /// Start a Target whose record of the Controller holds a control
    /// link as well.
    ///
    /// A revoke keeps such a record, because the link of the other
    /// direction stands. The Controller is then a known Point without
    /// a grant.
    pub async fn start_with_control_link() -> Self {
        let fixture = Self::start().await;
        {
            let mut store = fixture
                .daemon
                .trust_store()
                .lock()
                .expect("the trust store lock must hold");
            let mut record = store
                .get(&fixture.peer.device_id())
                .expect("the record must stand")
                .clone();
            record.control_link = Some(lptr_trust::store::ControlLink { since: 1000 });
            store.insert(record).expect("the record must be written");
        }
        fixture
    }

    /// Dial the Target again with the identity of the Controller.
    ///
    /// The call runs a whole handshake and admits the Session. It
    /// fails when the Target refuses the peer, the answer that a
    /// stranger reads.
    pub async fn redial(&mut self) -> Result<(), String> {
        let configs = lptr_secure::ServerConfigs::new(
            self.daemon.identity().signer(),
            Arc::new(lptr_daemon::TrustPeerLookup::new(Arc::clone(
                self.daemon.trust_store(),
            ))),
            Arc::new(lptr_daemon::TrustLinkGate::new(Arc::clone(
                self.daemon.link_manager(),
            ))),
        )
        .map_err(|error| error.to_string())?;
        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        let config = lptr_secure::client_config(
            self.peer.signer(),
            lptr_secure::ClientPolicy::Target(self.daemon.identity().device_id().clone()),
        )
        .map_err(|error| error.to_string())?;
        let (local, remote) = tokio::join!(
            lptr_secure::accept(server_io, &configs),
            lptr_secure::connect(client_io, config, lptr_secure::DialKind::Linked),
        );
        let (stream, outcome) = local.map_err(|error| error.to_string())?;
        let (peer_stream, _) = remote.map_err(|error| error.to_string())?;
        let session = Session::new(outcome.peer_device_id().clone(), outcome.mode(), false);
        self.daemon
            .admit_session(stream, outcome, session)
            .await
            .map_err(|error| error.to_string())?;
        self.stream = peer_stream;
        // The Controller dialed, so it is the initiator of the mux.
        self.session = Session::new(
            self.daemon.identity().device_id().clone(),
            SessionMode::Linked,
            true,
        );
        self.pending.clear();
        self.closed.clear();
        Ok(())
    }

    /// Start a Target whose Session closes a stalled write early.
    ///
    /// The Session of the Target closes when one write holds this
    /// long. A case with a Controller that reads nothing then needs no
    /// long wait.
    pub async fn start_with_write_stall(stall: Duration) -> Self {
        Self::start_with_bounds(None, Some(stall), false).await
    }

    /// Start a Target whose Session runs the given key update triggers.
    pub async fn start_with_policy(policy: Option<(u64, Duration)>) -> Self {
        Self::start_with_bounds(policy, None, false).await
    }

    /// Start a Target whose Controller stops reading at a key update.
    ///
    /// The Session of the Target refreshes its keys on the time
    /// trigger of `policy`. The peer takes no byte from that moment,
    /// so the flush of the refresh holds. The Session closes at
    /// `stall`.
    pub async fn start_with_key_update_stall(policy: (u64, Duration), stall: Duration) -> Self {
        Self::start_with_bounds(Some(policy), Some(stall), true).await
    }

    /// Start a Target with the bounds of one case.
    ///
    /// `stall_at_key_update` wraps the stream of the Session in the
    /// adapter that holds every flush after a key refresh.
    async fn start_with_bounds(
        policy: Option<(u64, Duration)>,
        write_stall: Option<Duration>,
        stall_at_key_update: bool,
    ) -> Self {
        let dir = tempfile::TempDir::new().expect("the data directory must exist");
        let daemon =
            Arc::new(Daemon::start(dir.path().to_path_buf()).expect("the service must start"));
        let holder_stop = Some(start_holder(dir.path()).await);
        let peer = Party::new();
        seed_trust(
            daemon.trust_store(),
            PeerRecord {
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
            },
        );
        if let Some((bytes, time)) = policy {
            daemon.set_key_update_triggers_for_test(bytes, time);
        }
        if let Some(stall) = write_stall {
            daemon.set_session_write_stall_for_test(stall);
        }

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
        let (stream, outcome) = local.expect("the listener must admit the peer");
        let (peer_stream, _) = remote.expect("the dial must complete");
        let session = Session::new(outcome.peer_device_id().clone(), outcome.mode(), false);
        // The adapter answers the flush of a key update with a wait.
        // The stream under it stays a real TLS stream of the Session.
        let mut refreshed = None;
        if stall_at_key_update {
            let stream = lptr_secure::StallAfterRefresh::new(stream);
            refreshed = Some(stream.refreshed());
            daemon
                .admit_session(stream, outcome, session)
                .await
                .expect("the Service must admit the session");
        } else {
            daemon
                .admit_session(stream, outcome, session)
                .await
                .expect("the Service must admit the session");
        }

        // The Controller dialed, so it is the initiator of the mux.
        let session = Session::new(
            daemon.identity().device_id().clone(),
            SessionMode::Linked,
            true,
        );
        Self {
            daemon,
            peer,
            stream: peer_stream,
            session,
            pending: std::collections::HashMap::new(),
            closed: std::collections::HashSet::new(),
            auto_credit: true,
            refreshed,
            holder_stop,
            _dir: dir,
        }
    }

    /// The Device of the Controller.
    pub fn peer_id(&self) -> DeviceId {
        self.peer.device_id()
    }

    /// Open one stream with a purpose and return its identifier.
    pub async fn open(&mut self, purpose: &str) -> u32 {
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
    /// The call returns the refusal code, or nothing when the gate
    /// admits the stream.
    pub async fn gate_answer(&mut self, stream_id: u32) -> Option<String> {
        loop {
            match self.next_event().await {
                MuxEvent::Data {
                    stream_id: id,
                    data,
                } if id == stream_id => {
                    return match decode_stream_msg(&data).expect("the answer must decode") {
                        StreamMsg::StreamAck { ok: true, .. } => None,
                        StreamMsg::StreamAck { code, .. } => {
                            Some(code.unwrap_or_else(|| "no code".to_string()))
                        }
                    };
                }
                // The credit and the close of an earlier stream can
                // still stand in the connection.
                MuxEvent::Credit { .. } | MuxEvent::StreamClosed { .. } => continue,
                other => panic!("expected the answer of the gate, got {other:?}"),
            }
        }
    }

    /// Open one exec stream and read the answer of the gate.
    pub async fn open_exec(&mut self) -> u32 {
        let stream_id = self.open(TERMINAL).await;
        let refusal = self.gate_answer(stream_id).await;
        assert_eq!(refusal, None, "the gate must admit the exec stream");
        stream_id
    }

    /// Send one message of the session protocol on a stream.
    pub async fn send(&mut self, stream_id: u32, message: &SessionMsg) {
        let body = session_msg::encode(message).expect("the message must encode");
        self.send_body(stream_id, &body).await;
    }

    /// Send one body on a stream, inside the credit of the Controller.
    pub async fn send_body(&mut self, stream_id: u32, body: &[u8]) {
        let frame = self
            .session
            .mux_mut()
            .build_data_frame(stream_id, body)
            .expect("the data frame must build");
        write_frame(&mut self.stream, &frame)
            .await
            .expect("the frame must reach the Target");
    }

    /// Send one start message with one command text.
    pub async fn start_command(&mut self, stream_id: u32, command: &str) {
        self.send(stream_id, &exec_start(vec![command.to_string()], None))
            .await;
    }

    /// Give credit back to the Target for one message.
    pub async fn grant_credit(&mut self, stream_id: u32, bytes: u32) {
        let frame = self
            .session
            .mux_mut()
            .build_credit(stream_id, bytes)
            .expect("the credit frame must build");
        if let Some(frame) = frame {
            write_frame(&mut self.stream, &frame)
                .await
                .expect("the frame must reach the Target");
        }
    }

    /// The credit that the Target may still spend on one stream.
    pub fn target_credit(&self, stream_id: u32) -> Option<u32> {
        self.session
            .mux()
            .credit_for(stream_id, CreditDirection::Receive)
    }

    /// Read one frame of the Target and take its event.
    pub async fn next_event(&mut self) -> MuxEvent {
        self.next_event_within(STEP).await
    }

    /// Read one frame of the Target inside a bound.
    pub async fn next_event_within(&mut self, bound: Duration) -> MuxEvent {
        loop {
            let frame = tokio::time::timeout(bound, read_frame(&mut self.stream))
                .await
                .expect("a frame must arrive inside the bound")
                .expect("the frame must read");
            if let Some(event) = self
                .session
                .mux_mut()
                .process_frame(&frame)
                .expect("the frame of the Target must be valid")
            {
                return event;
            }
        }
    }

    /// Take the next exec message of one stream.
    ///
    /// The call returns nothing when the Target closes the stream. It
    /// gives the credit of each message back, so a long output keeps
    /// flowing.
    pub async fn next_message(&mut self, stream_id: u32) -> Option<SessionMsg> {
        loop {
            if let Some(message) = self
                .pending
                .get_mut(&stream_id)
                .and_then(std::collections::VecDeque::pop_front)
            {
                return Some(message);
            }
            if self.closed.contains(&stream_id) {
                return None;
            }
            match self.next_event().await {
                MuxEvent::Data {
                    stream_id: id,
                    data,
                } => {
                    let message = session_msg::decode(&data).expect("the message must decode");
                    if self.auto_credit {
                        // The charge of one frame returns, so the two
                        // ends hold the same number.
                        self.grant_credit(id, lptr_secure::mux::data_charge(data.len()))
                            .await;
                    }
                    self.pending.entry(id).or_default().push_back(message);
                }
                MuxEvent::StreamClosed { stream_id: id } => {
                    self.closed.insert(id);
                }
                MuxEvent::Credit { .. } => continue,
                other => panic!("unexpected event on stream {stream_id}: {other:?}"),
            }
        }
    }

    /// Take the next message of one stream inside a bound.
    ///
    /// The call returns nothing at the bound and at the close of the
    /// stream. A case of the flow control reads the stall with it.
    pub async fn try_next_message(
        &mut self,
        stream_id: u32,
        bound: Duration,
    ) -> Option<SessionMsg> {
        loop {
            if let Some(message) = self
                .pending
                .get_mut(&stream_id)
                .and_then(std::collections::VecDeque::pop_front)
            {
                return Some(message);
            }
            if self.closed.contains(&stream_id) {
                return None;
            }
            let frame = match tokio::time::timeout(bound, read_frame(&mut self.stream)).await {
                Ok(Ok(frame)) => frame,
                // The bound passed, or the stream of the peer ended.
                _ => return None,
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
                }) => {
                    let message = session_msg::decode(&data).expect("the message must decode");
                    if self.auto_credit {
                        self.grant_credit(id, lptr_secure::mux::data_charge(data.len()))
                            .await;
                    }
                    self.pending.entry(id).or_default().push_back(message);
                }
                Some(MuxEvent::StreamClosed { stream_id: id }) => {
                    self.closed.insert(id);
                }
                _ => continue,
            }
        }
    }

    /// Read every message of one exec until its end.
    ///
    /// The call returns the output of both descriptors and the exit
    /// message.
    pub async fn read_exec(&mut self, stream_id: u32) -> ExecResult {
        let mut result = ExecResult::default();
        while let Some(message) = self.next_message(stream_id).await {
            match message {
                SessionMsg::ExecStarted { id, .. } => result.id = Some(id),
                SessionMsg::ExecOutput { fd, data } => {
                    if fd == FD_STDERR {
                        result.stderr.extend_from_slice(&data);
                    } else {
                        result.stdout.extend_from_slice(&data);
                    }
                }
                SessionMsg::Error { code, .. } => {
                    result.error = Some(code);
                    break;
                }
                SessionMsg::ExecExit { code, signal } => {
                    result.code = code;
                    result.signal = signal;
                    break;
                }
                other => panic!("the Target must send no {}", other.kind()),
            }
        }
        result
    }

    /// The number of streams that the gate gave to a provider.
    ///
    /// The count is the start probe of the Service. A refused stream
    /// never reaches the provider, so it never raises this number.
    pub fn admitted_streams(&self) -> u64 {
        self.daemon
            .providers()
            .lock()
            .expect("the provider lock must hold")
            .admitted_streams()
    }

    /// Whether the Session of the Target refreshed its traffic keys.
    ///
    /// The answer is false for a Target that holds no flush of a key
    /// update. Only a case of that kind reads this flag.
    pub fn key_update_started(&self) -> bool {
        self.refreshed
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// Stop the Service as `service run` does, and keep the holder.
    ///
    /// The Service ends the processes that it owns, blocks new
    /// admissions, and drops every Session. The relay of each stream then
    /// ends, and the holder ends each streamed child by the group rule.
    pub async fn stop_the_service(&self) {
        self.daemon.end_all_processes().await;
        self.daemon.signal_shutdown();
        if let Ok(mut channels) = self.daemon.session_channels().lock() {
            channels.clear();
        }
        if let Ok(mut sessions) = self.daemon.sessions().lock() {
            *sessions =
                lptr_secure::session::SessionTable::new(self.daemon.identity().device_id().clone());
        }
    }

    /// Wait until the Session of the Target is gone.
    pub async fn session_ended(&self) -> bool {
        let deadline = std::time::Instant::now() + STEP;
        while std::time::Instant::now() < deadline {
            let gone = self
                .daemon
                .sessions()
                .lock()
                .expect("the table lock must hold")
                .get(&self.peer.device_id())
                .is_none();
            if gone {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    /// Wait until the registry of the Target holds no row.
    ///
    /// The rows of the exec children come from the mirror of the holder.
    pub async fn registry_empty_within(&self, bound: Duration) -> bool {
        let deadline = std::time::Instant::now() + bound;
        while std::time::Instant::now() < deadline {
            if self.daemon.processes().row_count() == 0 {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        self.daemon.processes().row_count() == 0
    }

    /// Wait until the registry of the Target holds a number of rows.
    pub async fn wait_for_processes(&self, count: usize) -> bool {
        let deadline = std::time::Instant::now() + STEP;
        while std::time::Instant::now() < deadline {
            if self.daemon.processes().row_count() == count {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }
}

/// What one exec carried back to the Controller.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExecResult {
    /// The registry identifier of the process.
    pub id: Option<String>,
    /// The standard output of the command.
    pub stdout: Vec<u8>,
    /// The error output of the command.
    pub stderr: Vec<u8>,
    /// The exit code of the command.
    pub code: Option<i32>,
    /// The signal that ended the command.
    pub signal: Option<i32>,
    /// The refusal code of the Target.
    pub error: Option<String>,
}
