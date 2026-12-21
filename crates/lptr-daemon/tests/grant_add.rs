//! Simulation tests for `grant add`.
//!
//! The cases run two Services over in-memory connections. No real
//! network takes part. Every end runs the production code: the link
//! runners of the trust crate, the stream gate of the Service, and the
//! IPC server.
//!
//! The first-contact cases run the link runners over a relay of frames.
//! The relay can drop one frame, so a case observes a lost message. The
//! reverse cases run a real Session between two Services, and the relay
//! there cuts the answer of the peer.

mod common;
mod support;

use common::seed_trust;
use lptr_daemon::network::NetworkType;
use lptr_daemon::{AuthzError, Capability, GrantStreamAnswer, SessionRequest};
use lptr_identity::DeviceId;
use lptr_ipc::{
    CMD_GRANT_ADD, ClientMsg, GrantAddParams, GrantAddResult, GrantAllowResult, PROTOCOL_VERSION,
    ServerMsg, encode_body, read_msg, write_msg,
};
use lptr_secure::{DialKind, HandshakeOutcome, SessionMode};
use lptr_transport::stack::{
    AcceptResult, BoxFut, ConnResult, NetworkStack, OverlayAccept, OverlayPeer, StackState,
};
use lptr_trust::link::LinkKind;
use lptr_trust::store::{ControlGrant, ControlLink, PeerRecord};
use lptr_trust::wire::{self, InitiatorResult, ResponderDecision, ResponderResult};
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;
use support::live_link::{Service, spawn_session};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

/// The buffer size of an in-memory connection.
const DUPLEX_SIZE: usize = 64 * 1024;

/// The bound for one step of a case.
const STEP: Duration = Duration::from_secs(10);

/// The bound of a wait that must find no overlay route.
///
/// A ceremony that links records its route in a few milliseconds. This
/// bound holds a wide margin over that time.
const NO_ROUTE_BOUND: Duration = Duration::from_secs(2);

/// The exporter material that stands for one handshake.
const MATERIAL: [u8; 32] = [7u8; 32];

/// The number of frames that the responder sends before its answer.
///
/// The responder answers `link_info`, then `verify_start`, then
/// `link_ack`. A relay that keeps two frames drops the answer.
const FRAMES_BEFORE_THE_ANSWER: usize = 2;

// ---------------------------------------------------------------------------
// The first-contact harness
// ---------------------------------------------------------------------------

/// What the person at the dialer picks.
///
/// The dialer of a grant flow writes the grant, so the dialer
/// validates the pick. The person there reads the symbols from the
/// screen of the peer and picks the card that carries them.
#[derive(Clone, Copy)]
enum Pick {
    /// The card that carries the symbols of the handshake.
    True,
    /// A card that carries other symbols.
    Wrong,
}

/// Copy frames from one end to the other and stop after a count.
///
/// A frame carries its length in the first bytes, so the relay reads one
/// frame at a time. `keep` names how many frames pass. The relay ends
/// after the first frame above that count, and both ends then read the
/// end of their stream. A relay without a count passes every frame.
///
/// `watch` runs for every frame before the frame passes. It reads the
/// number of the frame, counted from zero. A case uses it to read the
/// two stores while one frame is still on the wire.
async fn relay_frames<R, W>(
    mut from: R,
    mut to: W,
    keep: Option<usize>,
    mut watch: impl FnMut(usize),
) where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut passed = 0usize;
    loop {
        let mut len = [0u8; lptr_proto::FRAME_LEN_SIZE];
        if from.read_exact(&mut len).await.is_err() {
            break;
        }
        let size = lptr_proto::decode_frame_len(&len) as usize;
        let mut body = vec![0u8; size];
        if from.read_exact(&mut body).await.is_err() {
            break;
        }
        if keep.is_some_and(|keep| passed >= keep) {
            break;
        }
        watch(passed);
        if to.write_all(&len).await.is_err() || to.write_all(&body).await.is_err() {
            break;
        }
        passed += 1;
    }
    // The end of the relay is the end of the connection. The reader on
    // the other side reads the end of its stream.
    let _ = to.shutdown().await;
}

/// What the two stores held while the acknowledgement was on the wire.
///
/// The peer writes its marker before it sends the acknowledgement. The
/// dialer writes its grant after it reads that message. A snapshot
/// while the message travels therefore shows the order of the two
/// writes.
#[derive(Clone, Copy, Debug)]
struct WriteOrder {
    /// Whether the peer held its control-link marker.
    peer_holds_link: bool,
    /// Whether the dialer held the grant of the peer.
    dialer_holds_grant: bool,
}

/// The two ends of one first-contact offer.
struct OfferEnd {
    /// What the dialer reported.
    dialer: Result<InitiatorResult, lptr_trust::TrustError>,
    /// What the peer reported.
    peer: Result<ResponderResult, lptr_trust::TrustError>,
    /// The two stores while the confirmation was on the wire.
    ///
    /// The value is `None` when no confirmation left the peer.
    order: Option<WriteOrder>,
}

/// Run one first-contact `grant add` offer between two Services.
///
/// The dialer offers control of itself with the grant kind. The person
/// at the peer allows the offer, and the person at the dialer picks a
/// card. Both ends run the production link runners over a relay of
/// frames. `keep` drops the frames of the peer above that count, so a
/// case observes a lost message.
async fn offer_control(
    dialer: &Service,
    peer: &Service,
    pick: Pick,
    keep: Option<usize>,
) -> OfferEnd {
    let (mut dialer_io, dialer_mid) = duplex(DUPLEX_SIZE);
    let (peer_mid, mut peer_io) = duplex(DUPLEX_SIZE);
    let (dialer_read, dialer_write) = tokio::io::split(dialer_mid);
    let (peer_read, peer_write) = tokio::io::split(peer_mid);
    // The relay reads the two stores while the confirmation of the peer
    // travels. The confirmation is the frame after the two frames of
    // the answer.
    let order: Arc<std::sync::Mutex<Option<WriteOrder>>> = Arc::new(std::sync::Mutex::new(None));
    let order_slot = Arc::clone(&order);
    let peer_daemon = Arc::clone(&peer.daemon);
    let dialer_daemon = Arc::clone(&dialer.daemon);
    let dialer_id = dialer.device_id();
    let peer_target_id = peer.device_id();
    // The dialer reaches the peer in full. The answers of the peer pass
    // the count of the case.
    tokio::spawn(relay_frames(dialer_read, peer_write, None, |_| {}));
    tokio::spawn(relay_frames(
        peer_read,
        dialer_write,
        keep,
        move |frame_number| {
            if frame_number != FRAMES_BEFORE_THE_ANSWER {
                return;
            }
            let seen = WriteOrder {
                peer_holds_link: holds_link(&peer_daemon, &dialer_id),
                dialer_holds_grant: holds_grant(&dialer_daemon, &peer_target_id),
            };
            if let Ok(mut slot) = order_slot.lock() {
                *slot = Some(seen);
            }
        },
    ));

    let dialer_key = dialer.daemon.identity().signer().public_key();
    let peer_key = peer.daemon.identity().signer().public_key();
    let dialer_outcome =
        HandshakeOutcome::from_parts(peer_key, SessionMode::LinkOnly, Some(MATERIAL));
    let peer_outcome =
        HandshakeOutcome::from_parts(dialer_key, SessionMode::LinkOnly, Some(MATERIAL));

    let peer_id = peer.device_id();
    let dialer_manager = Arc::clone(dialer.daemon.link_manager());
    let dialer_name = dialer.display_name();
    let offer = tokio::spawn(async move {
        wire::run_initiator_with_pick(
            &mut dialer_io,
            dialer_outcome,
            &peer_id,
            &dialer_name,
            LinkKind::Grant,
            &dialer_manager,
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            |_, _| {},
            // The person at the dialer picks a card of this end.
            move |_id, _cards, true_index| async move {
                Some(match pick {
                    Pick::True => true_index,
                    Pick::Wrong => (true_index + 1) % 3,
                })
            },
        )
        .await
    });

    let peer_manager = Arc::clone(peer.daemon.link_manager());
    let peer_name = peer.display_name();
    let answer = tokio::spawn(async move {
        wire::run_responder(
            &mut peer_io,
            peer_outcome,
            &peer_name,
            &peer_manager,
            async { ResponderDecision::Allow },
            // The person at the peer allows the offer and takes no
            // pick. The dialer validates.
            |_id, _cards, _true_index| async move { None },
            |_| {},
        )
        .await
    });

    let dialer_end = tokio::time::timeout(STEP, offer)
        .await
        .expect("the dialer must finish")
        .expect("the dialer task must finish");
    let peer_end = tokio::time::timeout(STEP, answer)
        .await
        .expect("the peer must finish")
        .expect("the peer task must finish");
    let order = order.lock().expect("the order lock must hold").take();
    OfferEnd {
        dialer: dialer_end,
        peer: peer_end,
        order,
    }
}

/// Return the record of a peer in the store of a Service.
fn record_of(service: &Service, peer: &DeviceId) -> Option<PeerRecord> {
    service
        .daemon
        .trust_store()
        .lock()
        .expect("the store lock must hold")
        .get(peer)
        .cloned()
}

/// Report whether the store of a Service holds the marker for a peer.
///
/// The marker says that the Service controls that peer.
fn holds_link(daemon: &lptr_daemon::Daemon, peer: &DeviceId) -> bool {
    daemon
        .trust_store()
        .lock()
        .ok()
        .and_then(|store| store.get(peer).map(|record| record.control_link.is_some()))
        .unwrap_or(false)
}

/// Report whether the store of a Service holds the grant of a peer.
///
/// The grant says that the peer controls the Service.
fn holds_grant(daemon: &lptr_daemon::Daemon, peer: &DeviceId) -> bool {
    daemon
        .trust_store()
        .lock()
        .ok()
        .map(|store| store.grant_for(peer).is_some())
        .unwrap_or(false)
}

/// Return the number of records in the store of a Service.
fn record_count(service: &Service) -> usize {
    service
        .daemon
        .trust_store()
        .lock()
        .expect("the store lock must hold")
        .len()
}

/// Return the consecutive failure count on disk.
fn failures_on_disk(service: &Service) -> u32 {
    lptr_trust::store::FailureCounter::load(service.data_dir.path().to_path_buf()).consecutive
}

// ---------------------------------------------------------------------------
// The first-contact cases
// ---------------------------------------------------------------------------

/// The ceremony writes the record of the peer before the grant.
///
/// The dialer offers control of itself. The person at the peer allows
/// the offer, and the person at the dialer picks the card. The dialer
/// validates that pick and sends its result. The peer then writes its
/// control-link marker and acknowledges, and the dialer writes the
/// grant on that message. The relay reads the two stores while the
/// acknowledgement travels, so the case observes the order of the two
/// writes. Each end holds one record with one marker, and the file of
/// the dialer keeps the mode of the store. The new Controller then
/// passes the grant check of the dialer.
///
/// Falsification: write the grant of the dialer before the
/// acknowledgement of the peer, in `run_grant_initiator` of
/// `lptr-trust/src/wire.rs`. The order assertion of this case then
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_contact_writes_peer_then_target() {
    let dialer = Service::software();
    let peer = Service::software();

    let end = offer_control(&dialer, &peer, Pick::True, None).await;
    let order = end
        .order
        .expect("the acknowledgement of the peer must reach the relay");
    let dialer_end = end.dialer.expect("the dialer must finish the offer");
    let peer_end = end.peer.expect("the peer must finish the offer");
    assert!(dialer_end.linked, "the dialer must report the grant");
    assert!(peer_end.linked, "the peer must report the link");

    // The order of the two writes. The record of the peer stands
    // while the confirmation is still on the wire. The grant of the
    // dialer does not.
    assert!(
        order.peer_holds_link,
        "the peer must write its marker before it acknowledges"
    );
    assert!(
        !order.dialer_holds_grant,
        "the dialer must write its grant after the acknowledgement"
    );

    let at_peer = record_of(&peer, &dialer.device_id()).expect("the peer must hold the record");
    assert!(
        at_peer.control_link.is_some(),
        "the peer must hold the control-link marker"
    );
    assert!(
        at_peer.control_grant.is_none(),
        "the peer must write no grant"
    );

    let at_dialer = record_of(&dialer, &peer.device_id()).expect("the dialer must hold the record");
    let grant = at_dialer
        .control_grant
        .as_ref()
        .expect("the dialer must hold the grant of the peer");
    assert_eq!(
        grant.controller_id,
        peer.device_id(),
        "the grant must name the peer"
    );
    assert!(
        grant.capabilities.is_empty(),
        "the grant must carry an empty capability list"
    );
    assert!(
        at_dialer.control_link.is_none(),
        "the dialer must write no control-link marker"
    );

    let mode = std::fs::metadata(dialer.data_dir.path().join("trust.json"))
        .expect("the trust file must exist")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode, 0o600,
        "the trust file must keep the mode of the store"
    );

    // A stream of the new Controller passes the grant check of the
    // dialer. The gate runs this check for every capability purpose.
    // The dialer serves the terminal capability, so that purpose
    // passes the whole check. A purpose without a provider names the
    // missing provider and never the missing grant.
    assert_eq!(
        dialer
            .daemon
            .authorize(&peer.device_id(), Capability::Terminal),
        Ok(()),
        "the terminal stream of the Controller must pass the check"
    );
    match dialer
        .daemon
        .authorize(&peer.device_id(), Capability::Screen)
    {
        Err(AuthzError::NoProvider(capability)) => assert_eq!(
            capability,
            Capability::Screen,
            "the answer must name the asked capability"
        ),
        other => {
            panic!("the screen stream of the Controller must pass the grant check: {other:?}")
        }
    }
}

/// A lost acknowledgement leaves the record of the peer alone.
///
/// The relay drops the `link_ack` frame. The peer wrote its marker
/// before that frame, so its record stays. The dialer never reads the
/// message, so it holds no grant. The next run of the command completes,
/// and the peer keeps its one record.
///
/// Falsification: write the grant of the dialer before the
/// acknowledgement arrives, in `run_grant_initiator` of
/// `lptr-trust/src/wire.rs`. The dialer then holds a grant after the
/// drop, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_link_ack_leaves_peer_record_only() {
    let dialer = Service::software();
    let peer = Service::software();

    let end = offer_control(&dialer, &peer, Pick::True, Some(FRAMES_BEFORE_THE_ANSWER)).await;
    assert!(
        end.dialer.is_err() || !end.dialer.as_ref().is_ok_and(|result| result.linked),
        "the dialer must not report a grant without the acknowledgement"
    );

    let at_peer = record_of(&peer, &dialer.device_id()).expect("the peer must hold the record");
    assert!(
        at_peer.control_link.is_some(),
        "the peer must hold its control-link marker after the drop"
    );
    let since = at_peer
        .control_link
        .as_ref()
        .expect("the marker must exist")
        .since;
    assert_eq!(
        record_count(&dialer),
        0,
        "the dialer must hold no record after the drop"
    );

    // The repeat runs the ceremony again.
    let end = offer_control(&dialer, &peer, Pick::True, None).await;
    assert!(
        end.dialer.expect("the dialer must finish").linked,
        "the repeat must complete"
    );
    assert_eq!(record_count(&peer), 1, "the peer must keep one record");
    let at_peer = record_of(&peer, &dialer.device_id()).expect("the peer must keep the record");
    assert_eq!(
        at_peer
            .control_link
            .as_ref()
            .expect("the marker must stay")
            .since,
        since,
        "the marker of the first run keeps its time"
    );
    assert!(
        record_of(&dialer, &peer.device_id())
            .and_then(|record| record.control_grant)
            .is_some(),
        "the repeat must write the grant of the dialer"
    );
}

/// A wrong pick writes nothing and counts a failure.
///
/// The person at the dialer picks a card that carries other symbols.
/// No end writes a record. The failure counter of the dialer rises,
/// because the dialer writes the grant and validates the pick.
///
/// Falsification: return `Ok(true)` from `validate_pick` of
/// `lptr-trust/src/link.rs` for every pick. The stores then hold
/// records and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_pick_writes_nothing_and_counts_failure() {
    let dialer = Service::software();
    let peer = Service::software();

    let end = offer_control(&dialer, &peer, Pick::Wrong, None).await;
    let dialer_end = end.dialer.expect("the dialer must finish the offer");
    let peer_end = end.peer.expect("the peer must finish the offer");
    assert!(!dialer_end.linked, "a wrong pick must give no grant");
    assert!(!peer_end.linked, "a wrong pick must give no link");

    assert_eq!(record_count(&dialer), 0, "the dialer must hold no record");
    assert_eq!(record_count(&peer), 0, "the peer must hold no record");
    assert_eq!(
        failures_on_disk(&dialer),
        1,
        "the end that validates the pick must count the failure"
    );
    assert_eq!(
        failures_on_disk(&peer),
        0,
        "the end that takes no pick must count no failure"
    );
}

// ---------------------------------------------------------------------------
// The reverse harness
// ---------------------------------------------------------------------------

/// Write the records of a finished control link.
///
/// The controller holds the control-link marker for the target, and the
/// target holds the grant of the controller. The two records stand for
/// a ceremony that ran before the case.
fn seed_control_link(controller: &Service, target: &Service) {
    let controller_key = controller.daemon.identity().signer().public_key();
    let target_key = target.daemon.identity().signer().public_key();
    seed_trust(
        controller.daemon.trust_store(),
        PeerRecord {
            device_id: target.device_id(),
            public_key_spki: target_key,
            display_name: "target".to_string(),
            linked_at: 1000,
            last_seen: 1000,
            control_grant: None,
            control_link: Some(ControlLink { since: 1000 }),
        },
    );
    seed_trust(
        target.daemon.trust_store(),
        PeerRecord {
            device_id: controller.device_id(),
            public_key_spki: controller_key,
            display_name: "controller".to_string(),
            linked_at: 1000,
            last_seen: 1000,
            control_grant: Some(ControlGrant {
                controller_id: controller.device_id(),
                granted_at: 1000,
                capabilities: Vec::new(),
            }),
            control_link: None,
        },
    );
}

/// What the two stores held while the answer of the peer was in flight.
///
/// The peer writes its marker before it answers. The caller writes its
/// grant after it reads the answer. A snapshot while the answer travels
/// therefore shows the order of the two writes.
#[derive(Clone, Copy, Debug)]
struct AnswerOrder {
    /// Whether the peer held its control-link marker for the caller.
    peer_holds_link: bool,
    /// Whether the caller held the grant of the peer.
    caller_holds_grant: bool,
}

/// A reader of the first answer of the peer after the arm.
///
/// The relay of the listener holds one of these. A case arms it before
/// the command and reads the snapshot after it.
#[derive(Clone)]
struct AnswerWatch {
    /// The arm flag. The relay clears it with the snapshot.
    armed: Arc<std::sync::atomic::AtomicBool>,
    /// The snapshot of the first answer after the arm.
    seen: Arc<std::sync::Mutex<Option<AnswerOrder>>>,
}

impl AnswerWatch {
    /// Build a watch that reads no answer yet.
    fn new() -> Self {
        Self {
            armed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            seen: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    /// Read the two stores at the next answer of the peer.
    fn arm(&self) {
        self.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Return the snapshot of the first answer after the arm.
    fn seen(&self) -> Option<AnswerOrder> {
        *self.seen.lock().expect("the watch lock must hold")
    }
}

/// The two ends of one live Session.
struct LiveSession {
    /// The handle of the dialer.
    _dialer: SessionRequest,
    /// The handle of the listener.
    _listener: SessionRequest,
    /// The cut flag of the relay of the listener.
    cut: Arc<std::sync::atomic::AtomicBool>,
    /// The reader of the first answer of the listener after the arm.
    watch: AnswerWatch,
}

/// Open one linked Session between two Services.
///
/// Both ends admit the Session through the production lifecycle. The
/// gate of the listener therefore decides every stream of the dialer.
/// The answers of the listener pass a relay. A case that sets the cut flag
/// loses the next answer, and the connection then ends. A case that arms
/// the watch reads the two stores while the next answer travels.
///
/// The configuration of the listener sends no ticket. It keeps no
/// session. The listener therefore sends nothing of its own after the
/// handshake. The first answer after the arm is the answer of the
/// gate.
async fn open_linked_session(dialer: &Service, listener: &Service) -> LiveSession {
    let (dialer_io, dialer_mid) = duplex(DUPLEX_SIZE);
    let (listener_mid, listener_io) = duplex(DUPLEX_SIZE);
    let (dialer_read, dialer_write) = tokio::io::split(dialer_mid);
    let (listener_read, listener_write) = tokio::io::split(listener_mid);
    let cut = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watch = AnswerWatch::new();

    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut { dialer_read }, &mut { listener_write }).await;
    });
    let relay_cut = Arc::clone(&cut);
    let relay_watch = watch.clone();
    let listener_daemon = Arc::clone(&listener.daemon);
    let dialer_daemon = Arc::clone(&dialer.daemon);
    let dialer_id = dialer.device_id();
    let listener_id = listener.device_id();
    tokio::spawn(async move {
        let mut from = listener_read;
        let mut to = dialer_write;
        let mut buf = vec![0u8; 4096];
        loop {
            let read = match from.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(read) => read,
            };
            // The case lost this answer. The connection ends with it.
            if relay_cut.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            // The case reads the two stores while this answer travels.
            if relay_watch
                .armed
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                let seen = AnswerOrder {
                    peer_holds_link: holds_link(&listener_daemon, &dialer_id),
                    caller_holds_grant: holds_grant(&dialer_daemon, &listener_id),
                };
                if let Ok(mut slot) = relay_watch.seen.lock() {
                    *slot = Some(seen);
                }
            }
            if to.write_all(&buf[..read]).await.is_err() {
                break;
            }
        }
        let _ = to.shutdown().await;
    });

    let configs = listener.server_configs();
    let accept = tokio::spawn(async move { lptr_secure::accept(listener_io, &configs).await });
    let config = dialer.client_config(listener.device_id());
    let (dial_stream, dial_outcome) = lptr_secure::connect(dialer_io, config, DialKind::Linked)
        .await
        .expect("the linked dial must complete");
    let (listen_stream, listen_outcome) = accept
        .await
        .expect("the listen task must finish")
        .expect("the listener must admit the dialer");

    let dialer_handle = spawn_session(&dialer.daemon, dial_stream, dial_outcome, true).await;
    let listener_handle =
        spawn_session(&listener.daemon, listen_stream, listen_outcome, false).await;
    LiveSession {
        _dialer: dialer_handle,
        _listener: listener_handle,
        cut,
        watch,
    }
}

// ---------------------------------------------------------------------------
// The reverse cases
// ---------------------------------------------------------------------------

/// The reverse path completes with no action at the peer.
///
/// The controller already controls the peer, so the command opens the
/// grant stream on the live Session. The peer writes its control-link
/// marker and answers. The controller writes the grant of the peer. The
/// relay reads the two stores while the answer travels, so the case
/// observes the order of the two writes. No request appears at the
/// peer, and both earlier markers keep their values.
///
/// Falsification: answer the grant purpose of the gate with a refusal.
/// The command then writes no grant and the case goes RED. Answer the
/// stream before the write of the marker in `write_reverse_link`: the
/// order assertion then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reverse_link_needs_no_action_at_peer() {
    let controller = Service::software();
    let peer = Service::software();
    seed_control_link(&controller, &peer);
    let session = open_linked_session(&controller, &peer).await;

    // The two markers of the seeded link, before the command.
    let grant_before = record_of(&peer, &controller.device_id())
        .and_then(|record| record.control_grant)
        .expect("the peer must hold the grant of the controller");
    let link_before = record_of(&controller, &peer.device_id())
        .and_then(|record| record.control_link)
        .expect("the controller must hold its marker");

    session.watch.arm();
    let started = std::time::Instant::now();
    let answer = tokio::time::timeout(
        STEP,
        lptr_daemon::grant_add_over_session(&controller.daemon, &peer.device_id()),
    )
    .await
    .expect("the command must answer inside the step bound")
    .expect("the reverse path must run");
    assert_eq!(
        answer,
        GrantStreamAnswer::Written,
        "the peer must write and admit"
    );
    assert!(
        started.elapsed() < STEP,
        "the command must answer inside the reply deadline of the client"
    );

    // The order of the two writes. The marker of the peer stands
    // while the answer is still on the wire. The grant of the
    // controller does not.
    let order = session
        .watch
        .seen()
        .expect("the answer of the peer must reach the relay");
    assert!(
        order.peer_holds_link,
        "the peer must write its marker before it answers"
    );
    assert!(
        !order.caller_holds_grant,
        "the controller must write its grant after the answer"
    );

    let at_peer = record_of(&peer, &controller.device_id()).expect("the peer must hold the record");
    assert!(
        at_peer.control_link.is_some(),
        "the peer must write its control-link marker"
    );
    let grant_after = at_peer
        .control_grant
        .as_ref()
        .expect("the grant of the controller must stay");
    assert_eq!(
        grant_after.controller_id, grant_before.controller_id,
        "the grant must keep the Point that it names"
    );
    assert_eq!(
        grant_after.granted_at, grant_before.granted_at,
        "the grant must keep its time"
    );
    assert_eq!(
        grant_after.capabilities, grant_before.capabilities,
        "the grant must keep its capability list"
    );
    let at_controller =
        record_of(&controller, &peer.device_id()).expect("the controller must hold the record");
    assert!(
        at_controller.control_grant.is_some(),
        "the controller must write the grant of the peer"
    );
    assert_eq!(
        at_controller
            .control_link
            .as_ref()
            .expect("the marker of the controller must stay")
            .since,
        link_before.since,
        "the marker of the controller must keep its time"
    );

    // No request appears at the peer.
    let requests = peer
        .daemon
        .link_manager()
        .lock()
        .expect("the manager lock must hold")
        .inbound_requests()
        .len();
    assert_eq!(requests, 0, "the reverse path creates no request");
    let _ = session;
}

/// A lost answer heals on the next run.
///
/// The relay loses the answer of the peer, and the Session of the
/// controller ends with it. The caller therefore reads the end of its
/// Session, and not a silent peer. The peer wrote its marker before it
/// answered, so that marker stays. The controller writes nothing. The
/// next run of the command reads the answer and writes the grant. The
/// marker of the peer keeps the time of the first write.
///
/// Falsification: answer the grant stream before the write of the
/// marker. The first assertion then finds no marker and the case goes
/// RED. Map the dropped reply channel to `NoAnswer` again in
/// `grant_add_over_session`: the answer assertion then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reverse_link_lost_ack_heals_on_retry() {
    let controller = Service::software();
    let peer = Service::software();
    seed_control_link(&controller, &peer);

    let session = open_linked_session(&controller, &peer).await;
    session.cut.store(true, std::sync::atomic::Ordering::SeqCst);
    let answer = tokio::time::timeout(
        STEP,
        lptr_daemon::grant_add_over_session(&controller.daemon, &peer.device_id()),
    )
    .await
    .expect("the command must answer inside the step bound")
    .expect("the reverse path must run");
    assert_eq!(
        answer,
        GrantStreamAnswer::SessionEnded,
        "the end of the Session must reach the caller as its own cause"
    );
    drop(session);

    let at_peer = record_of(&peer, &controller.device_id()).expect("the peer must hold the record");
    let since = at_peer
        .control_link
        .as_ref()
        .expect("the peer must write its marker before the answer")
        .since;
    assert!(
        record_of(&controller, &peer.device_id())
            .and_then(|record| record.control_grant)
            .is_none(),
        "the controller must write no grant without the answer"
    );

    // The next run reads the answer.
    let session = open_linked_session(&controller, &peer).await;
    let answer = tokio::time::timeout(
        STEP,
        lptr_daemon::grant_add_over_session(&controller.daemon, &peer.device_id()),
    )
    .await
    .expect("the command must answer inside the step bound")
    .expect("the reverse path must run");
    assert_eq!(
        answer,
        GrantStreamAnswer::Written,
        "the repeat must read the answer"
    );
    assert!(
        record_of(&controller, &peer.device_id())
            .and_then(|record| record.control_grant)
            .is_some(),
        "the repeat must write the grant"
    );
    assert_eq!(record_count(&peer), 1, "the peer must hold one record");
    assert_eq!(
        record_count(&controller),
        1,
        "the controller must hold one record"
    );
    assert_eq!(
        record_of(&peer, &controller.device_id())
            .and_then(|record| record.control_link)
            .expect("the marker must stay")
            .since,
        since,
        "the write of the peer is the same on every run"
    );
    let _ = session;
}

/// A revoked grant refuses the reverse path.
///
/// The peer removed the grant of the controller while the controller was
/// offline. Its record of the controller stays, because it holds the
/// other marker. The grant stream then meets the refusal, the controller
/// writes nothing, and it keeps its own marker.
///
/// Falsification: drop the grant check of the reverse branch in
/// `StreamGate::write_reverse_link`. The peer then writes a marker and
/// admits the stream, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reverse_link_after_revoke_gets_no_grant() {
    let controller = Service::software();
    let peer = Service::software();
    let controller_key = controller.daemon.identity().signer().public_key();
    let peer_key = peer.daemon.identity().signer().public_key();

    // The controller still holds its marker. The peer revoked the grant
    // of the controller and keeps its own marker.
    seed_trust(
        controller.daemon.trust_store(),
        PeerRecord {
            device_id: peer.device_id(),
            public_key_spki: peer_key,
            display_name: "peer".to_string(),
            linked_at: 1000,
            last_seen: 1000,
            control_grant: None,
            control_link: Some(ControlLink { since: 1000 }),
        },
    );
    seed_trust(
        peer.daemon.trust_store(),
        PeerRecord {
            device_id: controller.device_id(),
            public_key_spki: controller_key,
            display_name: "controller".to_string(),
            linked_at: 1000,
            last_seen: 1000,
            control_grant: None,
            control_link: Some(ControlLink { since: 1000 }),
        },
    );

    let session = open_linked_session(&controller, &peer).await;
    let answer = tokio::time::timeout(
        STEP,
        lptr_daemon::grant_add_over_session(&controller.daemon, &peer.device_id()),
    )
    .await
    .expect("the command must answer inside the step bound")
    .expect("the reverse path must run");
    assert_eq!(
        answer,
        GrantStreamAnswer::Refused(lptr_ipc::ERR_NO_GRANT.to_string()),
        "a caller without a grant must meet the refusal"
    );

    assert!(
        record_of(&controller, &peer.device_id())
            .and_then(|record| record.control_grant)
            .is_none(),
        "the controller must write nothing"
    );
    assert!(
        record_of(&controller, &peer.device_id())
            .and_then(|record| record.control_link)
            .is_some(),
        "the marker of the controller must stay"
    );
    let at_peer = record_of(&peer, &controller.device_id()).expect("the peer must keep its record");
    assert_eq!(
        at_peer
            .control_link
            .as_ref()
            .expect("the marker of the peer must stay")
            .since,
        1000,
        "the refusal must write nothing at the peer"
    );
    let _ = session;
}

// ---------------------------------------------------------------------------
// Two commands, one flow
// ---------------------------------------------------------------------------

/// Serve the dials of a Service on a local port.
///
/// The listener runs the production accept, the production link
/// responder, and the production session lifecycle. A first-contact
/// dial and a linked dial therefore both meet a real Service. The
/// counter of the return value rises with every accepted connection,
/// so a case reads how many dials arrived.
async fn serve_link_dials(service: &Service) -> (u16, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("the listener must bind");
    let port = listener
        .local_addr()
        .expect("the listener must hold an address")
        .port();
    let configs = service.server_configs();
    let daemon = Arc::clone(&service.daemon);
    let dials = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&dials);
    // The admitted sessions stay alive with the accept loop. A dropped
    // handle would end the session of the listener at once.
    let admitted: Arc<std::sync::Mutex<Vec<SessionRequest>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let configs = Arc::clone(&configs);
            let daemon = Arc::clone(&daemon);
            let admitted = Arc::clone(&admitted);
            tokio::spawn(async move {
                let Ok((stream, outcome)) = lptr_secure::accept(stream, configs.as_ref()).await
                else {
                    return;
                };
                match outcome.mode() {
                    SessionMode::LinkOnly => {
                        daemon.serve_link_only(stream, outcome, None).await;
                    }
                    SessionMode::Linked => {
                        let handle = spawn_session(&daemon, stream, outcome, false).await;
                        if let Ok(mut held) = admitted.lock() {
                            held.push(handle);
                        }
                    }
                }
            });
        }
    });
    (port, dials)
}

/// Follow the inbound request list of a Service and keep its peak.
///
/// The sampler runs until the case drops the handle. The peak is the
/// highest number of requests that one sample read.
struct RequestPeak {
    /// The highest sample.
    peak: Arc<AtomicUsize>,
    /// The sampler task.
    sampler: tokio::task::JoinHandle<()>,
}

impl RequestPeak {
    /// Start the sampler on one Service.
    fn follow(service: &Service) -> Self {
        let peak = Arc::new(AtomicUsize::new(0));
        let slot = Arc::clone(&peak);
        let daemon = Arc::clone(&service.daemon);
        let sampler = tokio::spawn(async move {
            loop {
                let count = daemon
                    .link_manager()
                    .lock()
                    .map(|manager| manager.inbound_requests().len())
                    .unwrap_or(0);
                slot.fetch_max(count, std::sync::atomic::Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });
        Self { peak, sampler }
    }

    /// Stop the sampler and return the peak.
    fn stop(self) -> usize {
        self.sampler.abort();
        self.peak.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Put one Point in the discovery cache of a Service.
fn cache_point(service: &Service, peer: &DeviceId, port: u16) {
    let mut cache = service
        .daemon
        .discovery_cache()
        .lock()
        .expect("the cache lock must hold");
    cache.insert(lptr_transport::DiscoveredPoint {
        device_id: peer.clone(),
        addrs: vec!["127.0.0.1".parse().expect("the address must parse")],
        port,
        target_capable: true,
        seen_at: std::time::Instant::now(),
    });
}

/// One IPC client of a Service.
struct IpcClient {
    /// The socket of the client.
    stream: tokio::net::UnixStream,
}

impl IpcClient {
    /// Send the `grant_add` command for one Point.
    async fn send_grant_add(&mut self, point: &str) {
        let params = encode_body(&GrantAddParams {
            point: point.to_string(),
            network: None,
            peer: None,
        })
        .expect("the params must encode");
        write_msg(
            &mut self.stream,
            &ClientMsg::Request {
                v: PROTOCOL_VERSION,
                cmd: CMD_GRANT_ADD.to_string(),
                params,
            },
        )
        .await
        .expect("the request must go out");
    }

    /// Send the `grant_add` command for one overlay candidate.
    ///
    /// The positional argument and the peer argument carry the same
    /// text, the way the command line sends them.
    async fn send_grant_add_network(&mut self, network: &str, peer: &str) {
        let params = encode_body(&GrantAddParams {
            point: peer.to_string(),
            network: Some(network.to_string()),
            peer: Some(peer.to_string()),
        })
        .expect("the params must encode");
        write_msg(
            &mut self.stream,
            &ClientMsg::Request {
                v: PROTOCOL_VERSION,
                cmd: CMD_GRANT_ADD.to_string(),
                params,
            },
        )
        .await
        .expect("the request must go out");
    }

    /// Read one message of the service.
    async fn read(&mut self, bound: Duration) -> ServerMsg {
        tokio::time::timeout(bound, read_msg(&mut self.stream))
            .await
            .expect("the message must arrive in time")
            .expect("the message must decode")
    }

    /// Read the three cards of the ceremony.
    ///
    /// The command streams the Point of the peer first. The cards
    /// follow it.
    async fn read_cards(&mut self) -> Vec<Vec<u8>> {
        loop {
            match self.read(STEP).await {
                ServerMsg::Update { body } => {
                    if let Ok(cards) = lptr_ipc::decode_body::<GrantAllowResult>(&body) {
                        return cards.cards;
                    }
                }
                other => panic!("the command must show the cards: {other:?}"),
            }
        }
    }

    /// Send the pick of the person to the service.
    async fn send_pick(&mut self, pick: usize) {
        let body = encode_body(&lptr_ipc::PickInput { pick }).expect("the pick must encode");
        write_msg(&mut self.stream, &ClientMsg::Input { body })
            .await
            .expect("the pick must go out");
    }

    /// Read the messages of one command until its final answer.
    async fn final_answer(&mut self) -> ServerMsg {
        loop {
            match self.read(STEP).await {
                ServerMsg::Update { .. } => continue,
                other => return other,
            }
        }
    }
}

/// Run the ceremony of one offer through the two Services.
///
/// The person at the peer allows the offer, and the Service of the
/// peer shows the three symbols. The person at the dialer then picks a
/// card of its own screen. `pick` selects the card that carries the
/// symbols, or another one.
///
/// The call returns after the pick reaches the Service of the dialer.
async fn run_the_ceremony(peer: &Service, dialer: &mut IpcClient, pick: Pick) {
    let mut handles = allow_inbound(peer).await;
    let view = tokio::time::timeout(STEP, handles.view_rx.recv())
        .await
        .expect("the view of the peer must arrive")
        .expect("the wire responder must send the view");
    let triple = match view {
        lptr_daemon::AllowView::Symbols(symbols) => symbols.triple,
        lptr_daemon::AllowView::Cards(_) => {
            panic!("the peer of a grant offer must show the symbols")
        }
    };
    let cards = dialer.read_cards().await;
    let true_index = cards
        .iter()
        .position(|card| *card == triple)
        .expect("one card of the dialer must carry the symbols");
    let chosen = match pick {
        Pick::True => true_index,
        Pick::Wrong => (true_index + 1) % cards.len(),
    };
    dialer.send_pick(chosen).await;
}

/// Two `grant add` commands for one Point share one flow.
///
/// The second command arrives while the first runs. The Service keeps
/// one flow per Point. One dial therefore reaches the peer, one request
/// stands there at any time, and one record comes out. Both commands
/// report the same answer.
///
/// Falsification: give every command an owner in `grant_add_entry`. The
/// second command then starts a flow of its own. That flow dials a
/// second time. The dial count and the request peak both rise, and the
/// case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_grant_add_share_one_flow() {
    let dialer = Service::software();
    let peer = Service::software();
    let (port, dials) = serve_link_dials(&peer).await;
    let requests = RequestPeak::follow(&peer);
    cache_point(&dialer, &peer.device_id(), port);

    // The IPC server of the dialer.
    let socket = dialer.data_dir.path().join("two.sock");
    let listener = tokio::net::UnixListener::bind(&socket).expect("the socket must bind");
    let uid = unsafe { libc::getuid() };
    let server = lptr_daemon::ipc_server::IpcServer::new(Arc::clone(&dialer.daemon), uid);

    let mut first = IpcClient {
        stream: tokio::net::UnixStream::connect(&socket)
            .await
            .expect("the first client must connect"),
    };
    let (accepted, _) = listener.accept().await.expect("the server must accept");
    server.handle_connection(accepted).await;
    let point = peer.device_id().full();
    first.send_grant_add(&point).await;

    // The second command starts while the flow of the first runs.
    wait_for_outbound(&dialer).await;
    let mut second = IpcClient {
        stream: tokio::net::UnixStream::connect(&socket)
            .await
            .expect("the second client must connect"),
    };
    let (accepted, _) = listener.accept().await.expect("the server must accept");
    server.handle_connection(accepted).await;
    second.send_grant_add(&point).await;

    // The person at the peer allows the one offer, and the person at
    // the dialer picks the card.
    run_the_ceremony(&peer, &mut first, Pick::True).await;

    let first_result = final_result(first.final_answer().await);
    let second_result = final_result(second.final_answer().await);
    assert_eq!(
        first_result.state, "granted",
        "the first command must grant"
    );
    assert_eq!(
        second_result.state, first_result.state,
        "the second command must report the answer of the first"
    );
    assert_eq!(
        second_result.peer_short_id, first_result.peer_short_id,
        "both commands must name the same Point"
    );

    assert_eq!(record_count(&dialer), 1, "one record comes out");
    assert_eq!(record_count(&peer), 1, "the peer holds one record");
    assert_eq!(
        peer.daemon
            .link_manager()
            .lock()
            .expect("the manager lock must hold")
            .inbound_requests()
            .len(),
        0,
        "the one request of the peer is finished"
    );
    assert_eq!(
        dials.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the two commands must make one dial"
    );
    assert_eq!(
        requests.stop(),
        1,
        "one request at a time must stand at the peer"
    );
}

/// How long both ends may hold a request after the client of the pick
/// went away.
const VANISH_BOUND: Duration = Duration::from_secs(5);

/// Count the open link requests of a Service.
fn open_requests(service: &Service) -> usize {
    service
        .daemon
        .link_manager()
        .lock()
        .expect("the manager lock must hold")
        .open_requests()
}

/// Connect one IPC client to the server of a Service.
async fn connect_client(
    server: &lptr_daemon::ipc_server::IpcServer,
    listener: &tokio::net::UnixListener,
    socket: &std::path::Path,
) -> IpcClient {
    let client = IpcClient {
        stream: tokio::net::UnixStream::connect(socket)
            .await
            .expect("the client must connect"),
    };
    let (accepted, _) = listener.accept().await.expect("the server must accept");
    server.handle_connection(accepted).await;
    client
}

/// A client that ends at the card prompt counts one failure.
///
/// The person at the peer allows the offer, and the dialer shows the
/// three cards. The client of the dialer then closes its connection at
/// the prompt. Within five seconds neither end holds an open request.
/// The counter of the dialer holds one failure, because the dialer
/// validates the pick. The counter of the peer holds none. No end
/// writes a record. The next command then runs the whole ceremony and
/// grants.
///
/// Falsification: drop the signal of the vanished client unsent in
/// `stream_outbound_flow` of `lptr-daemon/src/ipc_server.rs`. The
/// counter assertion then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_ends_at_the_card_prompt_counts_a_failure() {
    let dialer = Service::software();
    let peer = Service::software();
    let (port, _dials) = serve_link_dials(&peer).await;
    cache_point(&dialer, &peer.device_id(), port);

    let socket = dialer.data_dir.path().join("vanish.sock");
    let listener = tokio::net::UnixListener::bind(&socket).expect("the socket must bind");
    let uid = unsafe { libc::getuid() };
    let server = lptr_daemon::ipc_server::IpcServer::new(Arc::clone(&dialer.daemon), uid);
    let point = peer.device_id().full();

    let mut client = connect_client(&server, &listener, &socket).await;
    client.send_grant_add(&point).await;

    // The person at the peer allows the offer. The dialer shows its
    // cards, and the prompt of the pick opens.
    let mut handles = allow_inbound(&peer).await;
    let view = tokio::time::timeout(STEP, handles.view_rx.recv())
        .await
        .expect("the view of the peer must arrive")
        .expect("the wire responder must send the view");
    assert!(
        matches!(view, lptr_daemon::AllowView::Symbols(_)),
        "the peer of a grant offer must show the symbols"
    );
    assert_eq!(
        client.read_cards().await.len(),
        3,
        "the dialer shows three cards"
    );

    // The client ends at the prompt.
    let vanished_at = std::time::Instant::now();
    drop(client);

    let deadline = vanished_at + VANISH_BOUND;
    loop {
        let open = open_requests(&dialer) + open_requests(&peer);
        let counted = failures_on_disk(&dialer);
        if open == 0 && counted == 1 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "within {VANISH_BOUND:?} no request may stay open and the dialer must count \
             one failure: {open} open, {counted} counted"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        failures_on_disk(&peer),
        0,
        "the peer validates no pick, so it counts no failure"
    );
    assert_eq!(record_count(&dialer), 0, "the dialer must hold no record");
    assert_eq!(record_count(&peer), 0, "the peer must hold no record");

    // The next command starts clean and grants.
    let mut next = connect_client(&server, &listener, &socket).await;
    next.send_grant_add(&point).await;
    run_the_ceremony(&peer, &mut next, Pick::True).await;
    let result = final_result(next.final_answer().await);
    assert_eq!(result.state, "granted", "the next command must grant");
    assert_eq!(
        failures_on_disk(&dialer),
        0,
        "the completed link clears the counter"
    );
}

// ---------------------------------------------------------------------------
// The overlay harness
// ---------------------------------------------------------------------------

/// The overlay address that stands for the dialer of a case.
const DIALER_ADDRESS: &str = "198.51.100.2";

/// The overlay address that stands for the peer of a case.
const PEER_ADDRESS: &str = "198.51.100.3";

/// The network name of the overlay profile of a case.
const OVERLAY_NET: &str = "sim-net";

/// The profile identifier of the overlay profile of a case.
const OVERLAY_PROFILE: &str = "sim-profile";

/// A fake overlay stack that dials one local TCP port.
///
/// The peer list holds one row, and that row names the peer of the
/// case. A command over the overlay therefore resolves the candidate
/// from the production lookup. The dial reaches the listener of the
/// case on the loopback interface. The counter holds the number of
/// dials.
struct DialStack {
    /// The port of the listener of the peer.
    port: u16,
    /// The number of dials that this stack started.
    dials: Arc<AtomicUsize>,
}

impl NetworkStack for DialStack {
    fn state_sync(&self) -> StackState {
        StackState::Joined
    }

    fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
        Vec::new()
    }

    fn peers_sync(&self) -> Vec<OverlayPeer> {
        vec![OverlayPeer {
            name: "peer-node".to_string(),
            address: PEER_ADDRESS.to_string(),
            presence: "online".to_string(),
            path: None,
            relay: None,
            latency_ms: None,
        }]
    }

    fn dial(&self, _addr: &str, _port: u16) -> BoxFut<'_, ConnResult> {
        self.dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let port = self.port;
        Box::pin(async move {
            match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                Ok(stream) => Ok(Box::new(stream) as Box<dyn lptr_transport::Connection>),
                Err(source) => Err(lptr_transport::TransportError::Io {
                    context: "the fake overlay dial".to_string(),
                    source,
                }),
            }
        })
    }

    fn listen(&self, _port: u16) -> BoxFut<'_, AcceptResult> {
        Box::pin(async {
            Err(lptr_transport::TransportError::Io {
                context: "the dial stack listens nowhere".to_string(),
                source: std::io::Error::other("not supported"),
            })
        })
    }

    fn close(&self) -> BoxFut<'_, ()> {
        Box::pin(async {})
    }
}

/// A fake overlay stack that accepts on one local TCP listener.
///
/// Each accept names the overlay address of the dialer, the way a real
/// overlay accept does. A stack built without an address stands for a
/// backend that cannot name the peer.
///
/// The first listens can fail. Such a listen stands for the accept of
/// a listener that the overlay retired.
struct AcceptStack {
    /// The listener of the accepts.
    listener: tokio::net::TcpListener,
    /// The overlay address that every accept reports.
    peer_address: Option<String>,
    /// The count of listens that still fail before the first accept.
    failures_left: Arc<AtomicUsize>,
}

impl NetworkStack for AcceptStack {
    fn state_sync(&self) -> StackState {
        StackState::Joined
    }

    fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
        Vec::new()
    }

    fn peers_sync(&self) -> Vec<OverlayPeer> {
        vec![OverlayPeer {
            name: "dialer-node".to_string(),
            address: DIALER_ADDRESS.to_string(),
            presence: "online".to_string(),
            path: None,
            relay: None,
            latency_ms: None,
        }]
    }

    fn dial(&self, _addr: &str, _port: u16) -> BoxFut<'_, ConnResult> {
        Box::pin(async {
            Err(lptr_transport::TransportError::Io {
                context: "the accept stack dials nowhere".to_string(),
                source: std::io::Error::other("not supported"),
            })
        })
    }

    fn listen(&self, _port: u16) -> BoxFut<'_, AcceptResult> {
        Box::pin(async move {
            // Rust 1.99 renames the call to `try_update`. Rust 1.98 has
            // no such method, so the old name stays until every host
            // moved.
            #[allow(deprecated)]
            let failed = self
                .failures_left
                .fetch_update(
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                    |left| left.checked_sub(1),
                )
                .is_ok();
            if failed {
                return Err(lptr_transport::TransportError::Io {
                    context: "the fake overlay accept".to_string(),
                    source: std::io::Error::other("the listener retired"),
                });
            }
            let (stream, _) = self.listener.accept().await.map_err(|source| {
                lptr_transport::TransportError::Io {
                    context: "the fake overlay accept".to_string(),
                    source,
                }
            })?;
            Ok(OverlayAccept {
                conn: Box::new(stream) as Box<dyn lptr_transport::Connection>,
                peer_address: self.peer_address.clone(),
            })
        })
    }

    fn close(&self) -> BoxFut<'_, ()> {
        Box::pin(async {})
    }
}

/// A fake overlay stack whose dial never answers.
///
/// The dial parks until the caller drops its future. A walk that holds
/// such a candidate therefore ends at its own budget, and at nothing
/// else. The counter holds the number of dials.
struct SlowStack {
    /// The number of dials that this stack started.
    dials: Arc<AtomicUsize>,
}

impl NetworkStack for SlowStack {
    fn state_sync(&self) -> StackState {
        StackState::Joined
    }

    fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
        Vec::new()
    }

    fn peers_sync(&self) -> Vec<OverlayPeer> {
        Vec::new()
    }

    fn dial(&self, _addr: &str, _port: u16) -> BoxFut<'_, ConnResult> {
        self.dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async {
            std::future::pending::<()>().await;
            unreachable!("the slow dial never answers")
        })
    }

    fn listen(&self, _port: u16) -> BoxFut<'_, AcceptResult> {
        Box::pin(async {
            Err(lptr_transport::TransportError::Io {
                context: "the slow stack listens nowhere".to_string(),
                source: std::io::Error::other("not supported"),
            })
        })
    }

    fn close(&self) -> BoxFut<'_, ()> {
        Box::pin(async {})
    }
}

/// Register one overlay profile on a Service under a name.
fn register_overlay_named(
    service: &Service,
    profile_id: &str,
    name: &str,
    stack: Arc<dyn NetworkStack>,
) {
    {
        let mut registry = service
            .daemon
            .network_registry()
            .lock()
            .expect("the registry lock must hold");
        registry
            .add(
                profile_id.to_string(),
                NetworkType::Easytier,
                name.to_string(),
                None,
            )
            .expect("the registry must accept the profile");
    }
    assert!(
        service
            .daemon
            .insert_test_stack(profile_id.to_string(), stack),
        "the stack must reach the overlay state"
    );
}

/// Register the overlay profile of a case on a Service.
fn register_overlay(service: &Service, stack: Arc<dyn NetworkStack>) {
    register_overlay_named(service, OVERLAY_PROFILE, OVERLAY_NET, stack);
}

/// Write one overlay route into the hint store of a Service.
///
/// `rank` orders the candidate of the dial walk. A higher value comes
/// first.
fn seed_route(service: &Service, peer: &DeviceId, profile_id: &str, address: &str, rank: u64) {
    let mut hints = lptr_daemon::network::hints::HintStore::load(service.data_dir.path());
    hints.put(
        &peer.full(),
        profile_id,
        address,
        lptr_transport::DEFAULT_PORT,
        1_789_000_000,
        rank,
    );
    hints.save().expect("the route must reach the store");
}

/// Give a Service an overlay profile that dials the peer of a case.
///
/// The return value counts the dials of that profile.
fn serve_overlay_dials(service: &Service, port: u16) -> Arc<AtomicUsize> {
    let dials = Arc::new(AtomicUsize::new(0));
    let stack = Arc::new(DialStack {
        port,
        dials: Arc::clone(&dials),
    });
    register_overlay(service, stack);
    dials
}

/// Start the overlay accept loop of a Service on a local listener.
///
/// The Service runs the production accept loop of the daemon. Every
/// connection of that listener therefore takes the overlay path: the
/// handshake, the link responder, and the route record. The address
/// argument is the overlay address that each accept reports.
///
/// The return value holds the port of the listener and the task of the
/// accept loop. The case aborts that task at its end.
async fn serve_overlay_accepts(
    service: &Service,
    peer_address: Option<&str>,
) -> (u16, tokio::task::JoinHandle<()>) {
    let failures_left = Arc::new(AtomicUsize::new(0));
    serve_overlay_accepts_after_failures(service, peer_address, failures_left).await
}

/// Start the overlay accept loop of a Service on a stack whose first
/// listens fail.
///
/// `failures_left` holds the count of listens that fail before the
/// first accept. Every listen after them accepts on the local
/// listener, the way [`serve_overlay_accepts`] does. The case reads
/// the count to see that each failure took place.
async fn serve_overlay_accepts_after_failures(
    service: &Service,
    peer_address: Option<&str>,
    failures_left: Arc<AtomicUsize>,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("the listener must bind");
    let port = listener
        .local_addr()
        .expect("the listener must hold an address")
        .port();
    service
        .daemon
        .set_handshake_materials(port, service.server_configs());
    let stack = Arc::new(AcceptStack {
        listener,
        peer_address: peer_address.map(str::to_string),
        failures_left,
    });
    register_overlay(service, Arc::clone(&stack) as Arc<dyn NetworkStack>);
    let task = service
        .daemon
        .spawn_overlay_accept(stack as Arc<dyn NetworkStack>, OVERLAY_PROFILE.to_string())
        .expect("the accept loop must start");
    (port, task)
}

/// Return the overlay route that one data directory holds for a Point.
fn route_in(data_dir: &std::path::Path, peer: &DeviceId) -> Option<(String, u16)> {
    lptr_daemon::network::hints::HintStore::load(data_dir)
        .get(&peer.full(), OVERLAY_PROFILE)
        .map(|hint| (hint.address.clone(), hint.port))
}

/// Return the overlay route that a Service holds for a Point.
fn route_of(service: &Service, peer: &DeviceId) -> Option<(String, u16)> {
    route_in(service.data_dir.path(), peer)
}

/// Wait for an overlay route of a Point, or for the bound.
///
/// A case that must find no route waits the bound out. The wait ends
/// at the first route, or at `bound`.
async fn wait_for_route(
    service: &Service,
    peer: &DeviceId,
    bound: Duration,
) -> Option<(String, u16)> {
    let deadline = std::time::Instant::now() + bound;
    while std::time::Instant::now() < deadline {
        if let Some(route) = route_of(service, peer) {
            return Some(route);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    None
}

/// Send one overlay offer through the IPC server of a Service.
///
/// The command runs through the production IPC server of the dialer.
/// The stack of the dialer reaches the accept loop of the peer, so
/// both ends run the production overlay path. The caller reads the
/// answer from the returned client.
async fn send_overlay_offer(dialer: &Service) -> IpcClient {
    let socket = dialer.data_dir.path().join("overlay.sock");
    let listener = tokio::net::UnixListener::bind(&socket).expect("the socket must bind");
    let uid = unsafe { libc::getuid() };
    let server = lptr_daemon::ipc_server::IpcServer::new(Arc::clone(&dialer.daemon), uid);
    let mut client = IpcClient {
        stream: tokio::net::UnixStream::connect(&socket)
            .await
            .expect("the client must connect"),
    };
    let (accepted, _) = listener.accept().await.expect("the server must accept");
    server.handle_connection(accepted).await;
    client
        .send_grant_add_network(OVERLAY_NET, PEER_ADDRESS)
        .await;
    client
}

/// Run one overlay offer and let both persons answer.
///
/// `None` denies the offer at the peer. `Some(Pick::True)` allows it
/// there and picks the card of the symbols at the dialer.
/// `Some(Pick::Wrong)` picks a card that carries other symbols.
async fn offer_over_overlay(dialer: &Service, peer: &Service, answer: Option<Pick>) -> ServerMsg {
    let mut client = send_overlay_offer(dialer).await;
    let Some(answer) = answer else {
        deny_inbound(peer).await;
        return client.read(STEP).await;
    };
    run_the_ceremony(peer, &mut client, answer).await;
    client.final_answer().await
}

// ---------------------------------------------------------------------------
// The overlay cases
// ---------------------------------------------------------------------------

/// A finished overlay ceremony gives both ends a route.
///
/// The dialer offers control of itself over the overlay. The person at
/// the peer picks the card of the dialer, so the ceremony verifies the
/// identity behind the address. Both ends then hold the route of the
/// other one. The dialer holds the address that answered it. The peer
/// holds the address that reached it. The new Controller needs no
/// second ceremony to reach the Point that it now controls.
///
/// The peer records the route inside the ceremony, so the route
/// stands when the answer of the command arrives. The case therefore
/// reads the store one time, with no wait.
///
/// Falsification: drop the route of the link-only branch in
/// `spawn_overlay_accept` of `lptr-daemon/src/lib.rs`. The peer then
/// holds no route and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overlay_ceremony_gives_both_ends_a_route() {
    let dialer = Service::software();
    let peer = Service::software();
    let (port, accepts) = serve_overlay_accepts(&peer, Some(DIALER_ADDRESS)).await;
    let dials = serve_overlay_dials(&dialer, port);

    let reply = offer_over_overlay(&dialer, &peer, Some(Pick::True)).await;
    let result = final_result(reply);
    assert_eq!(result.state, "granted", "the offer must grant");
    assert_eq!(
        dials.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the offer must make one dial"
    );

    // The peer of the ceremony holds the route back to the dialer.
    let at_peer = route_of(&peer, &dialer.device_id())
        .expect("the peer must hold the route of the dialer when the answer arrives");
    assert_eq!(
        at_peer,
        (DIALER_ADDRESS.to_string(), lptr_transport::DEFAULT_PORT),
        "the peer must record the address that reached it"
    );

    // The dialer holds the same record for its own side.
    let at_dialer =
        route_of(&dialer, &peer.device_id()).expect("the dialer must record the route of the peer");
    assert_eq!(
        at_dialer,
        (PEER_ADDRESS.to_string(), lptr_transport::DEFAULT_PORT),
        "the dialer must record the address that answered it"
    );
    accepts.abort();
}

/// A dial of another wire version on the overlay accept names the overlay
/// address.
///
/// The overlay stack names the address of the dialer with no port. The
/// dialer sends a preamble of the next wire version and closes its write
/// side. The Service sends its version answer and no other byte. It
/// writes one `warn` line, and the line names the overlay address of the
/// stack.
///
/// Falsification: call `accept` in place of `accept_from_ip` in
/// `spawn_overlay_accept` of `lptr-daemon/src/lib.rs`. The line then
/// names the address `unknown`, and the case goes RED.
#[test]
fn an_overlay_dial_of_another_version_names_the_overlay_address() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the runtime must build");
    // The accept task runs on this thread, so the capture sees its line.
    let (received, lines) = lptr_log::capture::lines(|| {
        runtime.block_on(async {
            let service = Service::software();
            let (port, accepts) = serve_overlay_accepts(&service, Some(DIALER_ADDRESS)).await;
            let mut dialer = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("the dial must reach the accept loop");
            let mut preamble = lptr_proto::build_preamble(lptr_proto::DialKind::Linked);
            preamble[4] = lptr_proto::PROTOCOL_VERSION + 1;
            dialer
                .write_all(&preamble)
                .await
                .expect("the preamble must go out");
            dialer.shutdown().await.expect("the write side must close");
            let mut received = Vec::new();
            tokio::time::timeout(Duration::from_secs(10), dialer.read_to_end(&mut received))
                .await
                .expect("the Service must close inside the bound")
                .expect("the read must reach the end of the stream");
            accepts.abort();
            received
        })
    });

    assert_eq!(
        received,
        lptr_proto::build_version_answer(lptr_proto::PROTOCOL_VERSION),
        "the Service sends its version answer and no other byte"
    );
    let answer_lines: Vec<&(tracing::Level, String)> = lines
        .iter()
        .filter(|(_, line)| line.contains("inbound dial of another wire version"))
        .collect();
    assert_eq!(
        answer_lines.len(),
        1,
        "one line names the answer: {lines:?}"
    );
    let (level, line) = answer_lines[0];
    assert_eq!(
        *level,
        tracing::Level::WARN,
        "the line is a warn line: {line}"
    );
    assert!(
        line.contains(&format!("(address {DIALER_ADDRESS})")),
        "the line names the overlay address {DIALER_ADDRESS}: {line}"
    );
}

/// A denied overlay ceremony records no route.
///
/// The person at the peer denies the request, so no ceremony verifies
/// the identity behind the address. Neither end writes a marker, and
/// the peer records no route of the dialer.
///
/// Falsification: call the route hook of `serve_link_only` in
/// `lptr-daemon/src/lib.rs` before the pending window, in front of the
/// decision. The peer then holds a route and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn denied_overlay_ceremony_records_no_route() {
    let dialer = Service::software();
    let peer = Service::software();
    let (port, accepts) = serve_overlay_accepts(&peer, Some(DIALER_ADDRESS)).await;
    let _dials = serve_overlay_dials(&dialer, port);

    let result = final_result(offer_over_overlay(&dialer, &peer, None).await);
    assert_eq!(result.state, "denied", "the offer must report the denial");

    // The record of the route follows the ceremony, not the dial.
    assert_eq!(
        wait_for_route(&peer, &dialer.device_id(), NO_ROUTE_BOUND).await,
        None,
        "the denied ceremony must record no route of the dialer"
    );
    assert_eq!(record_count(&peer), 0, "the peer must write no record");
    assert_eq!(record_count(&dialer), 0, "the dialer must write no record");
    accepts.abort();
}

/// A failed route record ends the ceremony at the peer.
///
/// The route store of the peer takes no write, because a directory
/// stands at its path. The person at the peer allows the offer, and
/// the person at the dialer picks the right card. The peer commits its
/// marker and then fails to record the route.
///
/// The failed record ends the flow before its answer leaves. The
/// dialer therefore writes no grant, and no route of a failed ceremony
/// stays at the peer. The marker of the peer stands alone, as it does
/// after a lost message. The next run of the command completes the
/// offer.
///
/// Falsification: ignore the answer of `record_overlay_peer` in the
/// route hook of `serve_link_only` in `lptr-daemon/src/lib.rs`. The
/// offer then reports the grant and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_route_record_ends_the_ceremony() {
    let dialer = Service::software();
    let peer = Service::software();
    let (port, accepts) = serve_overlay_accepts(&peer, Some(DIALER_ADDRESS)).await;
    let _dials = serve_overlay_dials(&dialer, port);
    // A directory at the path of the route store fails every save.
    std::fs::create_dir(peer.data_dir.path().join("paths.json"))
        .expect("the directory of the case must exist");

    let result = final_result(offer_over_overlay(&dialer, &peer, Some(Pick::True)).await);
    assert_eq!(
        result.state, "failed",
        "the failed record must end the offer"
    );

    assert!(
        record_of(&dialer, &peer.device_id())
            .and_then(|record| record.control_grant)
            .is_none(),
        "the dialer must write no grant"
    );
    let at_peer = record_of(&peer, &dialer.device_id()).expect("the peer must hold its record");
    assert!(
        at_peer.control_link.is_some(),
        "the marker of the peer must stand alone"
    );
    assert_eq!(
        route_of(&peer, &dialer.device_id()),
        None,
        "no route of the failed ceremony may stay"
    );
    accepts.abort();
}

/// A wrong pick over the overlay records no route.
///
/// The person at the peer allows the offer. The person at the dialer
/// then picks a card that carries other symbols. The ceremony
/// therefore verifies no identity behind the address. Neither end
/// records a route of the other one, and neither end writes a record.
/// The failure counter of the dialer rises, because the dialer writes
/// the grant and validates the pick.
///
/// Falsification: move the verify hook of
/// `run_responder_with_verify_hook` in `lptr-trust/src/wire.rs` out of
/// the branch of a correct pick. Call it in front of that branch. The
/// peer then records a route and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_pick_over_the_overlay_records_no_route() {
    let dialer = Service::software();
    let peer = Service::software();
    let (port, accepts) = serve_overlay_accepts(&peer, Some(DIALER_ADDRESS)).await;
    let _dials = serve_overlay_dials(&dialer, port);

    let result = final_result(offer_over_overlay(&dialer, &peer, Some(Pick::Wrong)).await);
    assert_eq!(
        result.state, "failed",
        "the offer must report the failed verification"
    );

    // The record of the route follows a verified identity, not the
    // dial or the allow.
    assert_eq!(
        wait_for_route(&peer, &dialer.device_id(), NO_ROUTE_BOUND).await,
        None,
        "the wrong pick must record no route of the dialer at the peer"
    );
    assert_eq!(
        route_of(&dialer, &peer.device_id()),
        None,
        "the wrong pick must record no route of the peer at the dialer"
    );
    assert_eq!(record_count(&peer), 0, "the peer must write no record");
    assert_eq!(record_count(&dialer), 0, "the dialer must write no record");
    assert_eq!(
        failures_on_disk(&dialer),
        1,
        "the end that validates the pick must count the failure"
    );
    assert_eq!(
        failures_on_disk(&peer),
        0,
        "the end that takes no pick must count no failure"
    );
    accepts.abort();
}

/// The accept loop serves again after a failed listen.
///
/// The stack of the peer fails its first listen. The failure stands for
/// the accept of a listener that the overlay retired. The loop of the
/// Service waits, listens again, and serves the next connection. The
/// ceremony over that connection then completes, and the peer records
/// the route of the dialer.
///
/// Falsification: end the loop at a failed listen of an open stack in
/// `spawn_overlay_accept` of `lptr-daemon/src/lib.rs`. Put a `break` in
/// the place of the wait. No task then takes the connection of the
/// dialer, and the offer fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_accept_loop_serves_again_after_a_failed_listen() {
    let dialer = Service::software();
    let peer = Service::software();
    let failures_left = Arc::new(AtomicUsize::new(1));
    let (port, accepts) = serve_overlay_accepts_after_failures(
        &peer,
        Some(DIALER_ADDRESS),
        Arc::clone(&failures_left),
    )
    .await;
    let _dials = serve_overlay_dials(&dialer, port);

    let reply = offer_over_overlay(&dialer, &peer, Some(Pick::True)).await;
    assert_eq!(
        failures_left.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the first listen of the peer must fail"
    );
    let result = final_result(reply);
    assert_eq!(
        result.state, "granted",
        "the loop must serve the connection after the failed listen"
    );
    assert_eq!(
        route_of(&peer, &dialer.device_id()),
        Some((DIALER_ADDRESS.to_string(), lptr_transport::DEFAULT_PORT)),
        "the peer must record the route of the served connection"
    );
    accepts.abort();
}

/// A fake overlay stack whose close already started.
///
/// Every listen fails, the way a listen of a closed node fails. The
/// counter holds the number of listens.
struct ClosedStack {
    /// The number of listens that this stack answered.
    listens: Arc<AtomicUsize>,
}

impl NetworkStack for ClosedStack {
    fn state_sync(&self) -> StackState {
        StackState::Joined
    }

    fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
        Vec::new()
    }

    fn peers_sync(&self) -> Vec<OverlayPeer> {
        Vec::new()
    }

    fn dial(&self, _addr: &str, _port: u16) -> BoxFut<'_, ConnResult> {
        Box::pin(async {
            Err(lptr_transport::TransportError::Io {
                context: "the closed stack dials nowhere".to_string(),
                source: std::io::Error::other("the node closed"),
            })
        })
    }

    fn listen(&self, _port: u16) -> BoxFut<'_, AcceptResult> {
        self.listens
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async {
            Err(lptr_transport::TransportError::Io {
                context: "the closed stack listens nowhere".to_string(),
                source: std::io::Error::other("the node closed"),
            })
        })
    }

    fn is_closed(&self) -> bool {
        true
    }

    fn close(&self) -> BoxFut<'_, ()> {
        Box::pin(async {})
    }
}

/// A closed stack ends the accept loop at its first failed listen.
///
/// The close of a stack takes its listener, so every later listen
/// fails. The loop must end at once. A loop that waits and listens
/// again keeps the task of a stopped node alive. The shutdown of the
/// Service would then abort that task at its bound.
///
/// Falsification: drop the `is_closed` check of `spawn_overlay_accept`
/// in `lptr-daemon/src/lib.rs`. The loop then waits and listens again.
/// The task stays past the bound, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_closed_stack_ends_the_accept_loop() {
    let service = Service::software();
    service
        .daemon
        .set_handshake_materials(lptr_transport::DEFAULT_PORT, service.server_configs());
    let listens = Arc::new(AtomicUsize::new(0));
    let stack = Arc::new(ClosedStack {
        listens: Arc::clone(&listens),
    });
    let task = service
        .daemon
        .spawn_overlay_accept(stack as Arc<dyn NetworkStack>, OVERLAY_PROFILE.to_string())
        .expect("the accept loop must start");

    // The bound stays under the first wait of the loop. A loop that
    // waits for a new listen therefore misses it.
    let ended = tokio::time::timeout(lptr_daemon::OVERLAY_LISTEN_RETRY_FIRST / 2, task).await;
    assert!(
        matches!(ended, Ok(Ok(()))),
        "the loop of a closed stack must end before its first wait passes"
    );
    assert_eq!(
        listens.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the loop of a closed stack must listen one time"
    );
}

/// The count of listens that fail on the stack of the backoff case.
///
/// Two failures give the loop two waits, and the case compares them.
const FAILED_LISTENS: usize = 2;

/// The bound for one listen of the backoff case on the paused clock.
///
/// The bound stays above the longest wait of the loop. A loop that
/// never listens again therefore fails the case at this bound.
const RELISTEN_BOUND: Duration = Duration::from_secs(60);

/// A fake overlay stack that stays open while its first listens fail.
///
/// Each failed listen stands for the accept of a listener that the
/// overlay retired. The stack sends the clock time of each listen to
/// the case. A listen after the failures never returns, so the loop
/// stops there.
struct RetiredListenStack {
    /// The clock time of each listen goes to the case.
    listen_times: tokio::sync::mpsc::UnboundedSender<tokio::time::Instant>,
    /// The number of listens that this stack answered.
    listens: AtomicUsize,
}

impl NetworkStack for RetiredListenStack {
    fn state_sync(&self) -> StackState {
        StackState::Joined
    }

    fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
        Vec::new()
    }

    fn peers_sync(&self) -> Vec<OverlayPeer> {
        Vec::new()
    }

    fn dial(&self, _addr: &str, _port: u16) -> BoxFut<'_, ConnResult> {
        Box::pin(async {
            Err(lptr_transport::TransportError::Io {
                context: "the retired stack dials nowhere".to_string(),
                source: std::io::Error::other("the stack dials nowhere"),
            })
        })
    }

    fn listen(&self, _port: u16) -> BoxFut<'_, AcceptResult> {
        let answered = self
            .listens
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // The case holds the receiver until its last read. A send after
        // that read has no reader, and the case needs no such time.
        let _sent = self.listen_times.send(tokio::time::Instant::now());
        if answered >= FAILED_LISTENS {
            return Box::pin(std::future::pending());
        }
        Box::pin(async {
            Err(lptr_transport::TransportError::Io {
                context: "the fake overlay accept".to_string(),
                source: std::io::Error::other("the listener retired"),
            })
        })
    }

    fn close(&self) -> BoxFut<'_, ()> {
        Box::pin(async {})
    }
}

/// The accept loop makes its wait longer after each failed listen.
///
/// The stack of the case stays open, and its first two listens fail.
/// The loop waits after each failure and then listens again. The case
/// reads the clock time of each listen. The clock of the runtime is
/// paused, and it jumps to the end of each wait. The time between two
/// listens is therefore the wait of the loop alone.
///
/// The second wait must be longer than the first one. A fixed wait
/// makes a broken listener listen again at the same rate forever.
///
/// Falsification: drop the doubling of the wait in
/// `spawn_overlay_accept` of `lptr-daemon/src/lib.rs`. The second wait
/// then equals the first wait, and the case goes RED.
#[tokio::test(start_paused = true)]
async fn the_accept_loop_waits_longer_after_each_failed_listen() {
    let service = Service::software();
    service
        .daemon
        .set_handshake_materials(lptr_transport::DEFAULT_PORT, service.server_configs());
    let (listen_times, mut times_rx) = tokio::sync::mpsc::unbounded_channel();
    let stack = Arc::new(RetiredListenStack {
        listen_times,
        listens: AtomicUsize::new(0),
    });
    let task = service
        .daemon
        .spawn_overlay_accept(stack as Arc<dyn NetworkStack>, OVERLAY_PROFILE.to_string())
        .expect("the accept loop must start");

    // Two failed listens and the listen after them.
    let mut times = Vec::new();
    for _ in 0..=FAILED_LISTENS {
        let time = tokio::time::timeout(RELISTEN_BOUND, times_rx.recv())
            .await
            .expect("the loop must listen again inside the bound")
            .expect("the stack must report each listen");
        times.push(time);
    }
    task.abort();

    let first = times[1] - times[0];
    let second = times[2] - times[1];
    assert!(
        first >= lptr_daemon::OVERLAY_LISTEN_RETRY_FIRST,
        "the first wait must last at least the first wait of the loop, got {first:?}"
    );
    assert!(
        second >= first + lptr_daemon::OVERLAY_LISTEN_RETRY_FIRST / 2,
        "the second wait must exceed the first wait: first {first:?}, second {second:?}"
    );
}

/// Run one overlay ceremony of the Service over a relay of frames.
///
/// The peer runs `serve_link_only` with the route of the dialer, the
/// call of an overlay accept. The dialer runs the link runner. The
/// relay holds each answer of the peer for one moment. It reads the
/// route store of the peer while the confirmation travels.
///
/// The answer is what the store of the peer held at that moment. It
/// is `None` when no confirmation left the peer.
async fn route_before_the_answer(dialer: &Service, peer: &Service) -> Option<bool> {
    let (mut dialer_io, dialer_mid) = duplex(DUPLEX_SIZE);
    let (peer_mid, peer_io) = duplex(DUPLEX_SIZE);
    let (dialer_read, dialer_write) = tokio::io::split(dialer_mid);
    let (peer_read, peer_write) = tokio::io::split(peer_mid);

    let seen: Arc<std::sync::Mutex<Option<bool>>> = Arc::new(std::sync::Mutex::new(None));
    let slot = Arc::clone(&seen);
    let peer_dir = peer.data_dir.path().to_path_buf();
    let dialer_id = dialer.device_id();
    tokio::spawn(relay_frames(dialer_read, peer_write, None, |_| {}));
    tokio::spawn(relay_frames(
        peer_read,
        dialer_write,
        None,
        move |frame_number| {
            if frame_number != FRAMES_BEFORE_THE_ANSWER {
                return;
            }
            let holds = route_in(&peer_dir, &dialer_id).is_some();
            if let Ok(mut slot) = slot.lock() {
                *slot = Some(holds);
            }
        },
    ));

    let dialer_key = dialer.daemon.identity().signer().public_key();
    let peer_key = peer.daemon.identity().signer().public_key();
    let dialer_outcome =
        HandshakeOutcome::from_parts(peer_key, SessionMode::LinkOnly, Some(MATERIAL));
    let peer_outcome =
        HandshakeOutcome::from_parts(dialer_key, SessionMode::LinkOnly, Some(MATERIAL));

    // The peer takes the route of an overlay accept.
    let peer_daemon = Arc::clone(&peer.daemon);
    let route = lptr_daemon::OverlayRoute {
        profile_id: OVERLAY_PROFILE.to_string(),
        address: DIALER_ADDRESS.to_string(),
        port: lptr_transport::DEFAULT_PORT,
    };
    let answer = tokio::spawn(async move {
        peer_daemon
            .serve_link_only(peer_io, peer_outcome, Some(route))
            .await
    });

    // The person at the dialer picks the card that carries the symbols
    // of the peer. The dialer validates that pick.
    let peer_id = peer.device_id();
    let dialer_manager = Arc::clone(dialer.daemon.link_manager());
    let dialer_name = dialer.display_name();
    let offer = tokio::spawn(async move {
        wire::run_initiator_with_pick(
            &mut dialer_io,
            dialer_outcome,
            &peer_id,
            &dialer_name,
            LinkKind::Grant,
            &dialer_manager,
            tokio::sync::oneshot::channel::<()>().1,
            |_| {},
            |_, _| {},
            |_id, _cards, true_index| async move { Some(true_index) },
        )
        .await
    });

    // The person at the peer allows the offer. That end shows the
    // symbols and takes no pick.
    let mut handles = allow_inbound(peer).await;
    let view = tokio::time::timeout(STEP, handles.view_rx.recv())
        .await
        .expect("the view of the peer must arrive")
        .expect("the wire responder must send the view");
    assert!(
        matches!(view, lptr_daemon::AllowView::Symbols(_)),
        "the peer of a grant offer must show the symbols"
    );

    let dialer_end = tokio::time::timeout(STEP, offer)
        .await
        .expect("the dialer must finish")
        .expect("the dialer task must finish")
        .expect("the offer must run");
    assert!(dialer_end.linked, "the dialer must report the grant");
    let peer_end = tokio::time::timeout(STEP, answer)
        .await
        .expect("the peer must finish")
        .expect("the peer task must finish");
    assert!(
        matches!(peer_end, lptr_daemon::LinkOnlyEnd::Done(ref result) if result.linked),
        "the peer must report the link: {peer_end:?}"
    );

    seen.lock().expect("the order lock must hold").take()
}

/// The peer records the route before its answer leaves.
///
/// The relay holds the confirmation of the peer for one moment. The
/// dialer therefore still waits for that message, and its command
/// cannot have ended. The store of the peer already names the route
/// of the dialer at that moment. A command that ends on the answer
/// therefore always finds the route.
///
/// Falsification: move the route record of `serve_link_only` in
/// `lptr-daemon/src/lib.rs` behind the end of the flow. The store of
/// the peer then holds no route while the confirmation travels, and
/// the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_peer_records_the_route_before_its_answer() {
    let dialer = Service::software();
    let peer = Service::software();

    let seen = route_before_the_answer(&dialer, &peer)
        .await
        .expect("the confirmation of the peer must reach the relay");
    assert!(
        seen,
        "the peer must hold the route of the dialer before its confirmation leaves"
    );

    // The record names the address that reached the peer.
    assert_eq!(
        route_of(&peer, &dialer.device_id()),
        Some((DIALER_ADDRESS.to_string(), lptr_transport::DEFAULT_PORT)),
        "the peer must record the address that reached it"
    );
}

/// The number of Points of the concurrent record case.
const CONCURRENT_POINTS: usize = 16;

/// Every concurrent route record reaches the store.
///
/// The Service records the route of many Points at one time. Each
/// record loads the whole file, changes one entry, and saves the file
/// again. The lock of the Service holds that transaction, so no save
/// drops the record of another one.
///
/// Falsification: drop the guard of `record_overlay_peer` in
/// `lptr-daemon/src/lib.rs`. The saves then overwrite each other, and
/// the case goes RED with a lost route.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_route_records_keep_every_route() {
    let service = Service::software();
    let points: Vec<DeviceId> = (0..CONCURRENT_POINTS)
        .map(|index| DeviceId::from_spki(&[index as u8; 91]))
        .collect();

    // The records run at one time, one task for each Point.
    let mut tasks = Vec::new();
    for (index, point) in points.iter().enumerate() {
        let daemon = Arc::clone(&service.daemon);
        let point = point.clone();
        let address = format!("198.51.100.{}", index + 10);
        tasks.push(tokio::spawn(async move {
            let _ = daemon
                .record_overlay_peer(
                    OVERLAY_PROFILE,
                    &point,
                    &address,
                    lptr_transport::DEFAULT_PORT,
                )
                .await;
        }));
    }
    for task in tasks {
        tokio::time::timeout(STEP, task)
            .await
            .expect("each record must finish inside the step bound")
            .expect("each record task must finish");
    }

    // The store names every Point of the case.
    for (index, point) in points.iter().enumerate() {
        let address = format!("198.51.100.{}", index + 10);
        assert_eq!(
            route_of(&service, point),
            Some((address.clone(), lptr_transport::DEFAULT_PORT)),
            "the store must hold the route {address} of Point {index}"
        );
    }
}

/// The number of stored Points of the cancelled record case.
///
/// One write of a store of this size needs tens of milliseconds. The
/// steps of the case need microseconds. The second record therefore
/// starts far inside the write of the first one.
const SLOW_STORE_POINTS: usize = 20_000;

/// The address of the record that the case cancels.
const CANCELLED_ADDRESS: &str = "198.51.100.200";

/// The address of the record that follows the cancelled one.
const FOLLOWING_ADDRESS: &str = "198.51.100.201";

/// Fill the store of a Service with many Points.
///
/// A load and a save of such a store take a long time. The case below
/// needs that time, because it must start a second record inside one
/// write.
fn fill_store(data_dir: &std::path::Path, points: usize) {
    let mut store = lptr_daemon::network::hints::HintStore::load(data_dir);
    for index in 0..points {
        store.put(
            &format!("filler-{index:040}"),
            OVERLAY_PROFILE,
            "198.51.100.1",
            lptr_transport::DEFAULT_PORT,
            1000,
            500,
        );
    }
    store.save().expect("the store of the case must save");
}

/// A cancelled record holds the store to the end of its write.
///
/// The Service writes each route on a blocking thread. The caller of
/// that record can go away in the middle. The safety bound of a
/// ceremony cancels it. The blocking thread runs on. The lock must
/// therefore stand until that thread ends. A second record would
/// otherwise load the store from before the write. The save of that
/// record would then drop the first route.
///
/// The case polls the first record one time. That poll starts the
/// blocking write, because every step in front of it answers at once.
/// The case then drops the future, which is the cancel of the safety
/// bound. The store still holds no route at that moment, so the write
/// stands. The second record then runs to its end, and both routes
/// must stand in the store.
///
/// Falsification: take the guard of `record_overlay_peer` in
/// `lptr-daemon/src/lib.rs` out of the blocking closure. Hold it in
/// the caller again (`let _guard = self.route_write.lock().await;`).
/// The second record then loads the store under the first write, and
/// the case goes RED with one lost route.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_record_holds_the_store_to_the_end_of_its_write() {
    let service = Service::software();
    fill_store(service.data_dir.path(), SLOW_STORE_POINTS);
    let first = DeviceId::from_spki(&[41u8; 91]);
    let second = DeviceId::from_spki(&[42u8; 91]);

    // The first record starts its write, and the caller then goes
    // away.
    let daemon = Arc::clone(&service.daemon);
    let mut record = Box::pin(daemon.record_overlay_peer(
        OVERLAY_PROFILE,
        &first,
        CANCELLED_ADDRESS,
        lptr_transport::DEFAULT_PORT,
    ));
    let state = std::future::poll_fn(|cx| std::task::Poll::Ready(record.as_mut().poll(cx))).await;
    assert!(
        state.is_pending(),
        "the first record must stand in its blocking write"
    );
    assert_eq!(
        route_of(&service, &first),
        None,
        "the write of the first record must still run at the cancel"
    );
    drop(record);

    // The second record runs beside that write. It answers its own
    // save, and that save must stand.
    service
        .daemon
        .record_overlay_peer(
            OVERLAY_PROFILE,
            &second,
            FOLLOWING_ADDRESS,
            lptr_transport::DEFAULT_PORT,
        )
        .await
        .expect("the second record must save");

    assert_eq!(
        route_of(&service, &first),
        Some((CANCELLED_ADDRESS.to_string(), lptr_transport::DEFAULT_PORT)),
        "the store must hold the route of the cancelled record"
    );
    assert_eq!(
        route_of(&service, &second),
        Some((FOLLOWING_ADDRESS.to_string(), lptr_transport::DEFAULT_PORT)),
        "the store must hold the route of the second record"
    );
}

/// Two overlay commands for one candidate share one flow.
///
/// Neither command knows the Point behind the address, because no hint
/// and no Session name it. The Service keys the flow by the profile
/// and the address instead. One dial therefore reaches the peer, one
/// request stands there at any time, and one record comes out. Both
/// commands report the same answer.
///
/// Falsification: give every command an owner in `grant_add_entry` of
/// `lptr-daemon/src/lib.rs`. The second command then runs a flow of
/// its own. The dial count and the request peak both rise, and the
/// case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_overlay_commands_of_one_candidate_share_one_flow() {
    let dialer = Service::software();
    let peer = Service::software();
    let (port, accepts) = serve_overlay_accepts(&peer, Some(DIALER_ADDRESS)).await;
    let dials = serve_overlay_dials(&dialer, port);
    let requests = RequestPeak::follow(&peer);

    // The IPC server of the dialer.
    let socket = dialer.data_dir.path().join("two-overlay.sock");
    let listener = tokio::net::UnixListener::bind(&socket).expect("the socket must bind");
    let uid = unsafe { libc::getuid() };
    let server = lptr_daemon::ipc_server::IpcServer::new(Arc::clone(&dialer.daemon), uid);

    let mut first = IpcClient {
        stream: tokio::net::UnixStream::connect(&socket)
            .await
            .expect("the first client must connect"),
    };
    let (accepted, _) = listener.accept().await.expect("the server must accept");
    server.handle_connection(accepted).await;
    first
        .send_grant_add_network(OVERLAY_NET, PEER_ADDRESS)
        .await;

    // The second command starts while the flow of the first runs.
    wait_for_outbound(&dialer).await;
    let mut second = IpcClient {
        stream: tokio::net::UnixStream::connect(&socket)
            .await
            .expect("the second client must connect"),
    };
    let (accepted, _) = listener.accept().await.expect("the server must accept");
    server.handle_connection(accepted).await;
    second
        .send_grant_add_network(OVERLAY_NET, PEER_ADDRESS)
        .await;

    // The person at the peer allows the one offer, and the person at
    // the dialer picks the card.
    run_the_ceremony(&peer, &mut first, Pick::True).await;

    let first_result = final_result(first.final_answer().await);
    let second_result = final_result(second.final_answer().await);
    assert_eq!(
        first_result.state, "granted",
        "the first command must grant"
    );
    assert_eq!(
        second_result.state, first_result.state,
        "the second command must report the answer of the first"
    );
    assert_eq!(
        second_result.peer_short_id, first_result.peer_short_id,
        "both commands must name the same Point"
    );

    assert_eq!(record_count(&dialer), 1, "one record comes out");
    assert_eq!(record_count(&peer), 1, "the peer holds one record");
    assert_eq!(
        dials.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the two commands must make one dial"
    );
    assert_eq!(
        requests.stop(),
        1,
        "one request at a time must stand at the peer"
    );
    accepts.abort();
}

/// The reverse path stops at the budget of the dial walk.
///
/// The controller already controls the peer, so the command takes the
/// reverse path. No Session is open, so that path walks the dial
/// candidates. The first candidate never answers, and the walk budget
/// ends while that dial stands. The command therefore reports the
/// walk-timeout error, it never reaches the live second candidate, and
/// neither store changes.
///
/// Falsification: drop the budget of the candidate walk in
/// `dial_session_by_id` of `lptr-daemon/src/lib.rs`. The walk then
/// waits out the first candidate, the command answers after the step
/// bound, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_reverse_path_stops_at_the_walk_budget() {
    let controller = Service::software();
    let peer = Service::software();
    seed_control_link(&controller, &peer);

    // A one-second budget keeps the case short. Production keeps the
    // budget of the dial walk.
    let budget = Duration::from_secs(1);
    controller.daemon.set_dial_walk_deadline(budget);

    // The first candidate never answers. It ranks first through the
    // higher order value of its route.
    let slow = Arc::new(SlowStack {
        dials: Arc::new(AtomicUsize::new(0)),
    });
    let slow_dials = Arc::clone(&slow.dials);
    register_overlay_named(&controller, "slow-profile", "slow-net", slow);
    seed_route(
        &controller,
        &peer.device_id(),
        "slow-profile",
        PEER_ADDRESS,
        u64::MAX,
    );

    // The second candidate is live. The walk must never reach it.
    let (port, live_dials) = serve_link_dials(&peer).await;
    register_overlay(
        &controller,
        Arc::new(DialStack {
            port,
            dials: Arc::new(AtomicUsize::new(0)),
        }),
    );
    seed_route(
        &controller,
        &peer.device_id(),
        OVERLAY_PROFILE,
        PEER_ADDRESS,
        1,
    );

    let started = std::time::Instant::now();
    let answer = tokio::time::timeout(
        STEP,
        lptr_daemon::grant_add_over_session(&controller.daemon, &peer.device_id()),
    )
    .await
    .expect("the command must answer inside the step bound");
    let elapsed = started.elapsed();

    match answer {
        Err(lptr_daemon::ReverseGrantError::Dial(lptr_daemon::DialError::WalkTimeout(secs))) => {
            assert_eq!(secs, budget.as_secs(), "the error must carry the budget");
        }
        other => panic!("the walk must stop at the budget, got: {other:?}"),
    }
    assert!(
        elapsed < STEP,
        "the command must end at the budget, not at the first candidate; it took {elapsed:?}"
    );
    assert_eq!(
        slow_dials.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the walk must have started the first candidate"
    );
    assert_eq!(
        live_dials.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the walk must not reach the second candidate after the budget"
    );

    // Neither store changes. The controller keeps its marker and takes
    // no grant. The peer keeps the grant and takes no marker.
    let at_controller =
        record_of(&controller, &peer.device_id()).expect("the controller must keep its record");
    assert!(
        at_controller.control_link.is_some(),
        "the controller must keep its marker: {at_controller:?}"
    );
    assert!(
        at_controller.control_grant.is_none(),
        "the failed walk must write no grant: {at_controller:?}"
    );
    let at_peer = record_of(&peer, &controller.device_id()).expect("the peer must keep its record");
    assert!(
        at_peer.control_grant.is_some(),
        "the peer must keep the grant of the controller: {at_peer:?}"
    );
    assert!(
        at_peer.control_link.is_none(),
        "the failed walk must write no marker at the peer: {at_peer:?}"
    );
}

/// An open Session names the Point behind an overlay candidate.
///
/// The controller holds a Session to the peer through the profile, and
/// the store of the routes names nothing. The overlay command must
/// still name the Point behind the address. The Session carries the
/// profile and the address that it connected through. The command
/// therefore takes the reverse path. It completes with no ceremony, and
/// no request appears at the peer.
///
/// Falsification: drop the Session branch of `resolve_overlay_device`
/// in `lptr-daemon/src/ipc_server.rs`. The command then finds no Point,
/// it runs the first-contact path, and the case goes RED at the step
/// bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_session_names_the_point_of_a_candidate() {
    let controller = Service::software();
    let peer = Service::software();
    seed_control_link(&controller, &peer);
    let (port, _dials) = serve_link_dials(&peer).await;
    let dials = serve_overlay_dials(&controller, port);
    seed_route(
        &controller,
        &peer.device_id(),
        OVERLAY_PROFILE,
        PEER_ADDRESS,
        1,
    );

    // The linked dial opens the Session through the profile.
    let session = tokio::time::timeout(
        STEP,
        lptr_daemon::dial_session_by_id(&controller.daemon, &peer.device_id()),
    )
    .await
    .expect("the dial must answer inside the step bound")
    .expect("the linked dial must open the Session");

    // The store of the routes goes. The Session is now the only source
    // that names the Point behind the address.
    std::fs::remove_file(controller.data_dir.path().join("paths.json"))
        .expect("the route file must go");
    assert_eq!(
        route_of(&controller, &peer.device_id()),
        None,
        "no route must stay in the store"
    );
    let before = dials.load(std::sync::atomic::Ordering::SeqCst);

    let mut client = send_overlay_offer(&controller).await;
    let result = final_result(client.read(STEP).await);
    assert_eq!(
        result.state, "granted",
        "the reverse path must report the grant"
    );
    assert_eq!(
        result.peer_short_id,
        peer.device_id().short(),
        "the reply must name the Point of the Session"
    );
    assert_eq!(
        dials.load(std::sync::atomic::Ordering::SeqCst),
        before,
        "the reverse path must use the open Session and dial no second time"
    );
    assert_eq!(
        peer.daemon
            .link_manager()
            .lock()
            .expect("the manager lock must hold")
            .inbound_requests()
            .len(),
        0,
        "the reverse path must create no request at the peer"
    );
    let at_peer = record_of(&peer, &controller.device_id()).expect("the peer must hold the record");
    assert!(
        at_peer.control_link.is_some(),
        "the peer must write its control-link marker: {at_peer:?}"
    );
    let at_controller =
        record_of(&controller, &peer.device_id()).expect("the controller must hold the record");
    assert!(
        at_controller.control_grant.is_some(),
        "the controller must write the grant of the peer: {at_controller:?}"
    );
    let _ = session;
}

/// An inbound overlay Session names the address of its accept.
///
/// The controller opens a linked Session to the peer through the
/// overlay. The accept of the peer names the overlay address of the
/// controller. The inbound Session keeps that address, so `grant show`
/// at the peer names it together with the profile.
///
/// Falsification: record an empty address in the linked branch of
/// `spawn_overlay_accept` of `lptr-daemon/src/lib.rs`. `grant show` then
/// names no address and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_inbound_overlay_session_names_the_address_of_the_accept() {
    let controller = Service::software();
    let peer = Service::software();
    seed_control_link(&controller, &peer);
    let (port, accepts) = serve_overlay_accepts(&peer, Some(DIALER_ADDRESS)).await;
    let _dials = serve_overlay_dials(&controller, port);
    seed_route(
        &controller,
        &peer.device_id(),
        OVERLAY_PROFILE,
        PEER_ADDRESS,
        1,
    );

    let session = tokio::time::timeout(
        STEP,
        lptr_daemon::dial_session_by_id(&controller.daemon, &peer.device_id()),
    )
    .await
    .expect("the dial must answer inside the step bound")
    .expect("the linked dial must open the Session");

    // The peer admits the inbound Session in its own task.
    let deadline = std::time::Instant::now() + STEP;
    while peer
        .daemon
        .sessions()
        .lock()
        .expect("the table lock must hold")
        .get(&controller.device_id())
        .is_none()
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the peer must admit the inbound Session"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let params = encode_body(&lptr_ipc::PointParams {
        point: controller.device_id().full(),
        network: None,
    })
    .expect("the params must encode");
    let reply = lptr_daemon::router::route(&peer.daemon, lptr_ipc::CMD_GRANT_SHOW, &params).await;
    let shown: lptr_ipc::GrantShowResult = match reply {
        ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        } => lptr_ipc::decode_body(&body).expect("the result must decode"),
        other => panic!("grant show must answer with a result: {other:?}"),
    };
    assert_eq!(
        (shown.address.as_str(), shown.network.as_str()),
        (DIALER_ADDRESS, OVERLAY_PROFILE),
        "the inbound Session must name the address of the accept and its profile"
    );
    assert!(shown.online, "a Point with a Session is online");
    let _ = session;
    accepts.abort();
}

/// Read the result of a final reply.
fn final_result(msg: ServerMsg) -> GrantAddResult {
    match msg {
        ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        } => lptr_ipc::decode_body(&body).expect("the result must decode"),
        other => panic!("the command must answer with a result: {other:?}"),
    }
}

/// Wait until the Service holds an outbound link request.
async fn wait_for_outbound(service: &Service) {
    let deadline = std::time::Instant::now() + STEP;
    while std::time::Instant::now() < deadline {
        let running = service
            .daemon
            .link_manager()
            .lock()
            .expect("the manager lock must hold")
            .current_or_recent()
            .is_some();
        if running {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the flow of the first command must start");
}

/// Wait until the Service holds an inbound link request and return its ID.
async fn wait_for_inbound(service: &Service) -> String {
    let deadline = std::time::Instant::now() + STEP;
    while std::time::Instant::now() < deadline {
        let found = service
            .daemon
            .link_manager()
            .lock()
            .expect("the manager lock must hold")
            .inbound_requests()
            .first()
            .map(|request| request.id_hex());
        if let Some(id) = found {
            return id;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the offer must reach the peer");
}

/// Allow the inbound request of a Service, as the person at that end.
///
/// The link manager shows a request a moment before the flow registers
/// its decision entry. The allow can therefore miss the entry at first.
/// The call retries that miss inside the bound of one step.
async fn allow_inbound(service: &Service) -> lptr_daemon::AllowHandles {
    let request_id = wait_for_inbound(service).await;
    let deadline = std::time::Instant::now() + STEP;
    loop {
        match service
            .daemon
            .decision_registry()
            .resolve_allow(&request_id)
        {
            Ok(handles) => return handles,
            Err(lptr_daemon::RegistryError::NotFound { .. })
                if std::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(error) => panic!("the request must take the allow: {error:?}"),
        }
    }
}

/// Deny the inbound request of a Service, as the person at that end.
///
/// A deny before the flow registers its decision entry finds no entry
/// and does nothing. The call therefore repeats the deny until the
/// request leaves the pending list, inside the bound of one step.
async fn deny_inbound(service: &Service) {
    let request_id = wait_for_inbound(service).await;
    let deadline = std::time::Instant::now() + STEP;
    loop {
        service.daemon.decision_registry().resolve_deny(&request_id);
        let pending = service
            .daemon
            .link_manager()
            .lock()
            .expect("the manager lock must hold")
            .inbound_requests()
            .iter()
            .any(|request| request.id_hex() == request_id);
        if !pending {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the request must take the deny"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
