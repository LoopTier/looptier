//! Integration tests of the liveness probe of a linked Session.
//!
//! The Target is a real Service with a session holder in this process.
//! Each peer is a raw end of a Session that the case drives frame by
//! frame. No real network takes part.

mod common;

use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{Party, seed_trust};
use lptr_cap_terminal::client::connect;
use lptr_cap_terminal::session_msg::{self, SessionMsg};
use lptr_daemon::{Daemon, StreamMsg, decode_stream_msg};
use lptr_secure::SessionMode;
use lptr_secure::mux::MuxEvent;
use lptr_secure::session::{Session, read_frame, write_frame};
use lptr_trust::store::{ControlGrant, PeerRecord};
use tokio::io::{AsyncWriteExt, duplex};
use tokio_rustls::client;

/// The buffer size of the in-memory connection.
const DUPLEX_SIZE: usize = 256 * 1024;

/// The bound of one short step of the case.
const STEP: Duration = Duration::from_secs(20);

/// The silence before a PING, as the spec states it.
const IDLE: Duration = Duration::from_secs(15);

/// The slack of one timed step on a loaded host.
const SLACK: Duration = Duration::from_millis(1500);

/// The longest wait for the close of a silent peer.
const CLOSE_BOUND: Duration = Duration::from_secs(90);

/// A log sink that keeps every byte of the captured log.
#[derive(Clone)]
struct LogSink(Arc<Mutex<Vec<u8>>>);

impl LogSink {
    /// Return the whole captured log as one text.
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap_or_else(|held| held.into_inner()))
            .into_owned()
    }
}

impl Write for LogSink {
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

/// The raw end of one Session of a peer.
struct Peer {
    /// The key of the peer.
    party: Party,
    /// The TLS stream of the peer.
    stream: client::TlsStream<tokio::io::DuplexStream>,
    /// The session record with the mux of this end.
    session: Session,
}

impl Peer {
    /// Open one stream with a purpose and read the answer of the gate.
    async fn open_admitted(&mut self, purpose: &str) -> u32 {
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
        loop {
            match self.next_event().await {
                Some(MuxEvent::Data {
                    stream_id: id,
                    data,
                }) if id == stream_id => {
                    let answer = decode_stream_msg(&data).expect("the answer must decode");
                    assert!(
                        matches!(answer, StreamMsg::StreamAck { ok: true, .. }),
                        "the gate must admit the stream: {answer:?}"
                    );
                    return stream_id;
                }
                Some(MuxEvent::Credit { .. }) => {}
                other => panic!("expected the answer of the gate, got {other:?}"),
            }
        }
    }

    /// Send one message of the session protocol on a stream.
    async fn send(&mut self, stream_id: u32, message: &SessionMsg) {
        let body = session_msg::encode(message).expect("the message must encode");
        let frame = self
            .session
            .mux_mut()
            .build_data_frame(stream_id, &body)
            .expect("the data frame must build");
        write_frame(&mut self.stream, &frame)
            .await
            .expect("the frame must reach the Target");
    }

    /// Read one frame of the Target and take its event.
    ///
    /// The answer is `None` at the end of the connection.
    async fn next_event(&mut self) -> Option<MuxEvent> {
        loop {
            let frame = tokio::time::timeout(CLOSE_BOUND, read_frame(&mut self.stream))
                .await
                .expect("a frame or the end must come inside the bound")
                .ok()?;
            if let Some(event) = self
                .session
                .mux_mut()
                .process_frame(&frame)
                .expect("the frame of the Target must be valid")
            {
                return Some(event);
            }
        }
    }
}

/// One Target with a session holder in this process.
struct Target {
    /// The Service under test.
    daemon: Arc<Daemon>,
    /// The data directory of the Service and of its holder.
    dir: tempfile::TempDir,
}

impl Target {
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

    /// Write the record of a new peer with a grant and return the peer.
    fn granted_party(&self, name: &str) -> Party {
        let party = Party::new();
        seed_trust(
            self.daemon.trust_store(),
            PeerRecord {
                control_grant: Some(ControlGrant {
                    controller_id: party.device_id(),
                    granted_at: 1000,
                    capabilities: Vec::new(),
                }),
                ..party.record(name)
            },
        );
        party
    }

    /// Run one handshake of the given intent and return both ends.
    async fn handshake(
        &self,
        party: &Party,
        kind: lptr_secure::DialKind,
    ) -> (
        tokio_rustls::server::TlsStream<tokio::io::DuplexStream>,
        lptr_secure::HandshakeOutcome,
        client::TlsStream<tokio::io::DuplexStream>,
    ) {
        let (client_io, server_io) = duplex(DUPLEX_SIZE);
        let configs = self.configs();
        let policy = match kind {
            lptr_secure::DialKind::Link => lptr_secure::ClientPolicy::Learn,
            _ => lptr_secure::ClientPolicy::Target(self.daemon.identity().device_id().clone()),
        };
        let config = lptr_secure::client_config(party.signer(), policy)
            .expect("the dialer configuration must build");
        let (local, remote) = tokio::join!(
            lptr_secure::accept(server_io, &configs),
            lptr_secure::connect(client_io, config, kind),
        );
        let (stream, outcome) = local.expect("the listener must admit the peer");
        let (peer_stream, _) = remote.expect("the dial must complete");
        (stream, outcome, peer_stream)
    }

    /// Admit one linked Session of a peer and return the raw end.
    async fn linked_peer(&self, party: Party) -> Peer {
        let (stream, outcome, peer_stream) =
            self.handshake(&party, lptr_secure::DialKind::Linked).await;
        assert_eq!(outcome.mode(), SessionMode::Linked);
        let session = Session::new(outcome.peer_device_id().clone(), outcome.mode(), false);
        self.daemon
            .admit_session(stream, outcome, session)
            .await
            .expect("the Service must admit the session");
        Peer {
            party,
            stream: peer_stream,
            // The peer dialed, so it is the initiator of the mux.
            session: Session::new(
                self.daemon.identity().device_id().clone(),
                SessionMode::Linked,
                true,
            ),
        }
    }

    /// Wait until the Service holds no Session with a peer.
    async fn session_gone(&self, party: &Party) -> bool {
        let deadline = Instant::now() + CLOSE_BOUND;
        while Instant::now() < deadline {
            let gone = self
                .daemon
                .sessions()
                .lock()
                .expect("the table lock must hold")
                .get(&party.device_id())
                .is_none();
            if gone {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }
}

/// The number of clients of one session in the list of the holder.
async fn attached_of(data_dir: &Path, name: &str) -> Option<u32> {
    let mut connection = connect(data_dir).await.expect("the holder must answer");
    connection
        .send(&SessionMsg::SessionList { controller: None })
        .await
        .expect("the request must go out");
    match connection.recv().await {
        Ok(SessionMsg::Sessions { list, .. }) => list
            .into_iter()
            .find(|summary| summary.name == name)
            .map(|summary| summary.attached),
        other => panic!("the list must come: {other:?}"),
    }
}

/// Report whether a log line closes the Session of a peer silently.
fn closed_silent(log: &str, party: &Party) -> bool {
    let short = party.device_id().short();
    log.lines().any(|line| {
        line.contains("linked session closed")
            && line.contains(&short)
            && line.contains("peer_silent")
    })
}

/// A silent peer gets two PINGs, and its Session closes 45 seconds after
/// its last frame.
///
/// A holder runs in this process with the session `live`. A local client
/// attaches with 80 by 24. Peer R attaches over a linked Session with 100
/// by 30, so the pane takes that size. R then sends nothing: it reads
/// every frame and answers none. Peer M holds a linked Session and reads
/// nothing. M is hostile: 20 seconds after its link, it sends the start
/// of a frame and never the rest. Peer L holds a link-only connection and
/// reads it.
///
/// R reads a PING 15 seconds after its last frame, and one more after 30
/// seconds. It reads two PINGs in all. The Session closes 45 seconds after
/// the last frame of R. The start of a frame is no frame, so the Session
/// of M closes 45 seconds after its link too. The log names the reason
/// `peer_silent` for R and for M, and no stalled write. The attachment of
/// R ends. The holder lists the local client alone, and that client reads
/// the size of 80 by 24 again. L reads no frame in 20 seconds of silence,
/// so a link-only connection gets no PING.
///
/// The case takes about one minute.
///
/// Falsification: set `LIVENESS_IDLES` in `src/lib.rs` to 4, the timing
/// with the close at 60 seconds. R then reads a third PING, and the PING
/// count assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_peer_closes() {
    let sink = LogSink(Arc::new(Mutex::new(Vec::new())));
    let writer = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new("debug"))
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    tracing::subscriber::set_global_default(subscriber)
        .expect("the case sets the only subscriber of its process");

    let dir = tempfile::TempDir::new().expect("the data directory must exist");
    let daemon = Arc::new(Daemon::start(dir.path().to_path_buf()).expect("the service must start"));
    let target = Target { daemon, dir };
    let data_dir = target.dir.path().to_path_buf();

    // The holder of the Target, in this process.
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let holder_dir = data_dir.clone();
    let holder = tokio::spawn(async move {
        lptr_cap_terminal::holder::serve_until(&holder_dir, async {
            let _ = stop_rx.await;
        })
        .await
    });
    let socket = lptr_cap_terminal::holder::socket::socket_path(&data_dir);
    let deadline = Instant::now() + STEP;
    while !socket.exists() {
        assert!(Instant::now() < deadline, "the holder must bind its socket");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut setup = connect(&data_dir).await.expect("the holder must answer");
    setup
        .send(&SessionMsg::SessionNew {
            name: Some("live".to_string()),
            cwd: Some(data_dir.display().to_string()),
            shell: Some("/bin/sh".to_string()),
            cols: 80,
            rows: 24,
            attach: false,
            controller: None,
            kind: None,
            agent: None,
            program: None,
        })
        .await
        .expect("the request must go out");
    assert!(matches!(
        setup.recv().await,
        Ok(SessionMsg::SessionStarted { .. })
    ));

    // The local client of 80 by 24. A task keeps every size it reads.
    let mut local = connect(&data_dir).await.expect("the holder must answer");
    local
        .send(&SessionMsg::SessionAttach {
            session: "live".to_string(),
            cols: Some(80),
            rows: Some(24),
            control: false,
            controller: None,
            rejoin: None,
        })
        .await
        .expect("the request must go out");
    let sizes: Arc<Mutex<Vec<(u16, u16)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&sizes);
    let local_reader = tokio::spawn(async move {
        while let Ok(message) = local.recv().await {
            if let SessionMsg::Resized { cols, rows, .. } = message {
                seen.lock()
                    .unwrap_or_else(|held| held.into_inner())
                    .push((cols, rows));
            }
        }
    });
    let sizes_now = || {
        sizes
            .lock()
            .unwrap_or_else(|held| held.into_inner())
            .clone()
    };

    // Peer L: a link-only connection that reads for 20 seconds.
    let link_party = target.granted_party("link");
    let (stream, outcome, mut link_stream) = target
        .handshake(&link_party, lptr_secure::DialKind::Link)
        .await;
    assert_eq!(outcome.mode(), SessionMode::LinkOnly);
    let link_daemon = Arc::clone(&target.daemon);
    let link_flow =
        tokio::spawn(async move { link_daemon.serve_link_only(stream, outcome, None).await });
    let link_silence = tokio::spawn(async move {
        let silent = tokio::time::timeout(STEP, read_frame(&mut link_stream))
            .await
            .is_err();
        (silent, link_stream)
    });

    // Peer M: a linked Session that reads nothing. A task notes the time
    // at which its Session leaves the table.
    let mute = target.linked_peer(target.granted_party("mute")).await;
    let mute_linked = Instant::now();
    let mute_close = tokio::spawn({
        let daemon = Arc::clone(&target.daemon);
        let id = mute.party.device_id();
        async move {
            let deadline = Instant::now() + CLOSE_BOUND;
            while Instant::now() < deadline {
                let gone = daemon
                    .sessions()
                    .lock()
                    .expect("the table lock must hold")
                    .get(&id)
                    .is_none();
                if gone {
                    return Some(mute_linked.elapsed());
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            None
        }
    });
    // 20 seconds after its link, M sends the length of a frame of 64
    // bytes. Then it sends 10 bytes of the body, and the rest never comes.
    let Peer {
        party: mute_party,
        stream: mut mute_stream,
        ..
    } = mute;
    let mute_part = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(20)).await;
        let mut part = lptr_proto::encode_frame_len(64).to_vec();
        part.extend_from_slice(&[0u8; 10]);
        mute_stream
            .write_all(&part)
            .await
            .expect("the part must reach the Target");
        mute_stream.flush().await.expect("the part must go out");
        mute_stream
    });

    // Peer R: a linked Session that attaches and then answers nothing.
    let mut reader = target.linked_peer(target.granted_party("reader")).await;
    let stream_id = reader.open_admitted("terminal").await;
    reader
        .send(
            stream_id,
            &SessionMsg::SessionAttach {
                session: "live".to_string(),
                cols: Some(100),
                rows: Some(30),
                control: false,
                controller: None,
                rejoin: None,
            },
        )
        .await;
    let last_frame = Instant::now();
    let mut pings = Vec::new();
    let mut attached = false;
    // A Session that does not close at 45 seconds sends a third PING. The
    // loop then ends, and the count assertion below fails.
    let ended = loop {
        match reader.next_event().await {
            Some(MuxEvent::Ping { .. }) => {
                pings.push(last_frame.elapsed());
                if pings.len() > 2 {
                    break last_frame.elapsed();
                }
            }
            Some(MuxEvent::Data { data, .. }) => {
                if matches!(session_msg::decode(&data), Ok(SessionMsg::Attached { .. })) {
                    attached = true;
                }
            }
            Some(_) => {}
            None => break last_frame.elapsed(),
        }
    };
    assert!(attached, "peer R attached");
    assert!(
        sizes_now().contains(&(100, 30)),
        "the attach of R set the size: {:?}",
        sizes_now()
    );

    // Two PINGs, about 15 seconds apart, then the close.
    assert_eq!(pings.len(), 2, "two PINGs before the close: {pings:?}");
    let mut before = Duration::ZERO;
    for (index, at) in pings.iter().chain([&ended]).enumerate() {
        let gap = at.saturating_sub(before);
        assert!(
            gap >= IDLE - Duration::from_millis(100) && gap < IDLE + SLACK,
            "step {index} came {gap:?} after the one before: {pings:?}, end {ended:?}"
        );
        before = *at;
    }
    assert!(
        ended >= IDLE * 3 - Duration::from_millis(100) && ended < IDLE * 3 + SLACK,
        "the close comes 45 seconds after the last frame: {ended:?}"
    );

    // The close ends the attachment and frees the size rule.
    assert!(target.session_gone(&reader.party).await);
    let deadline = Instant::now() + STEP;
    while attached_of(&data_dir, "live").await != Some(1) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        attached_of(&data_dir, "live").await,
        Some(1),
        "the local client stays alone"
    );
    let deadline = Instant::now() + STEP;
    while sizes_now().last() != Some(&(80, 24)) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        sizes_now().last(),
        Some(&(80, 24)),
        "the size rule is free again: {:?}",
        sizes_now()
    );

    // M ends the same way, 45 seconds after its link: the start of a
    // frame did not count. L read no PING.
    let mute_closed = mute_close
        .await
        .expect("the watch task must not panic")
        .expect("M must end");
    assert!(
        mute_closed >= IDLE * 3 - Duration::from_millis(100) && mute_closed < IDLE * 3 + SLACK,
        "the Session of M closes 45 seconds after its link: {mute_closed:?}"
    );
    let mute_stream = mute_part.await.expect("the task of M must not panic");
    let (silent, link_stream) = link_silence.await.expect("the read task must not panic");
    assert!(silent, "a link-only connection gets no frame, so no PING");
    let log = sink.text();
    assert!(
        closed_silent(&log, &reader.party),
        "the log names peer_silent for R"
    );
    assert!(
        closed_silent(&log, &mute_party),
        "the log names peer_silent for M"
    );
    assert!(!log.contains("write_stalled"), "no write stalled");

    drop(link_stream);
    link_flow.abort();
    drop(mute_stream);
    local_reader.abort();
    let _ = stop_tx.send(());
    tokio::time::timeout(STEP, holder)
        .await
        .expect("the holder must stop")
        .expect("the holder task must end")
        .expect("the holder must end in order");
}
