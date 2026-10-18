//! Tests of the link runners at their ends.
//!
//! A case drives one end of a flow by hand over an in-memory connection.
//! The other end runs the production runner of the crate. No TLS takes
//! part: the runners read the frames of the mux alone.

mod common;

use common::{
    Lines, MATERIAL, Point, Stores, break_file, capture, clear, lines_with, make_point,
    make_stores, outcome_with,
};
use lptr_identity::DeviceId;
use lptr_secure::mux::MuxEvent;
use lptr_secure::session::{Session, read_frame, write_frame};
use lptr_secure::{LinkGate, SessionMode};
use lptr_trust::link::{LinkKind, PENDING_WINDOW_SECS, RequestState, VERIFICATION_WINDOW_SECS};
use lptr_trust::wire::{
    self, FlowEnd, LINK_NONCE_LEN, LinkMsg, LinkNonce, READ_TIMEOUT_SECS, ResponderDecision,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{DuplexStream, duplex};

/// The buffer size of the in-memory connection.
const DUPLEX_SIZE: usize = 64 * 1024;

/// A CBOR body that decodes as no link message.
///
/// The body is a map with one field. It carries no `type` field, so the
/// decode of the message fails.
const UNDECODABLE: [u8; 4] = [0xA1, 0x61, b'x', 0x01];

/// The nonce of a hand-made result.
const SCRIPT_NONCE: [u8; LINK_NONCE_LEN] = [9u8; LINK_NONCE_LEN];

// ---------------------------------------------------------------------------
// The end that a case drives by hand
// ---------------------------------------------------------------------------

/// The end of the link stream that a case drives by hand.
///
/// Every call returns `None` when the connection ended. The case then
/// reads the end of the runner under test.
struct Script {
    /// The connection of this end.
    io: DuplexStream,
    /// The mux state of this end.
    session: Session,
    /// The link stream.
    stream_id: u32,
}

impl Script {
    /// Open the link stream as the dialer and name the kind.
    async fn dial(mut io: DuplexStream, target: &DeviceId, kind: LinkKind) -> Option<Self> {
        let mut session = Session::new(target.clone(), SessionMode::LinkOnly, true);
        let stream_id = session.mux_mut().open_stream("link").ok()?;
        let open = session.mux().build_open_stream(stream_id, "link").ok()?;
        write_frame(&mut io, &open).await.ok()?;
        let mut script = Self {
            io,
            session,
            stream_id,
        };
        script.send(&LinkMsg::link_info("Script", kind)).await?;
        Some(script)
    }

    /// Answer the dialer as the target.
    ///
    /// The call reads the open frame and the `link_info` of the dialer.
    /// It then sends its own `link_info` of the kind.
    async fn answer(mut io: DuplexStream, dialer: &DeviceId, kind: LinkKind) -> Option<Self> {
        let mut session = Session::new(dialer.clone(), SessionMode::LinkOnly, false);
        let mut opened = None;
        loop {
            let frame = read_frame(&mut io).await.ok()?;
            match session.mux_mut().process_frame(&frame).ok()? {
                Some(MuxEvent::StreamOpened { stream_id, .. }) => opened = Some(stream_id),
                Some(MuxEvent::Data { .. }) => break,
                _ => continue,
            }
        }
        let mut script = Self {
            io,
            session,
            stream_id: opened?,
        };
        script.send(&LinkMsg::link_info("Script", kind)).await?;
        Some(script)
    }

    /// Send one link message.
    async fn send(&mut self, msg: &LinkMsg) -> Option<()> {
        let body = wire::encode_msg(msg).ok()?;
        self.send_raw(&body).await
    }

    /// Send one raw body on the link stream.
    async fn send_raw(&mut self, body: &[u8]) -> Option<()> {
        let frame = self
            .session
            .mux_mut()
            .build_data_frame(self.stream_id, body)
            .ok()?;
        write_frame(&mut self.io, &frame).await.ok().map(|_| ())
    }

    /// Close the link stream and keep the connection open.
    async fn close_stream(&mut self) -> Option<()> {
        let frame = self.session.mux().build_close_stream(self.stream_id).ok()?;
        write_frame(&mut self.io, &frame).await.ok().map(|_| ())
    }

    /// Read the next link message of the runner under test.
    async fn read(&mut self) -> Option<LinkMsg> {
        loop {
            let frame = read_frame(&mut self.io).await.ok()?;
            match self.session.mux_mut().process_frame(&frame).ok()? {
                Some(MuxEvent::Data { data, .. }) => return wire::decode_msg(&data).ok(),
                _ => continue,
            }
        }
    }

    /// Read the next link message and keep it when the check holds.
    async fn expect(&mut self, check: impl Fn(&LinkMsg) -> bool) -> Option<LinkMsg> {
        let msg = self.read().await?;
        check(&msg).then_some(msg)
    }
}

/// Report whether a message is `link_info`.
fn is_info(msg: &LinkMsg) -> bool {
    matches!(msg, LinkMsg::LinkInfo { .. })
}

/// Report whether a message is `verify_start`.
fn is_start(msg: &LinkMsg) -> bool {
    matches!(msg, LinkMsg::VerifyStart {})
}

/// Report whether a message is a `verify_result` that admits the link.
fn is_ok_result(msg: &LinkMsg) -> bool {
    matches!(msg, LinkMsg::VerifyResult { ok: true, .. })
}

/// Hold the request ID that a runner reports at the creation.
fn id_holder() -> Arc<Mutex<Option<String>>> {
    Arc::new(Mutex::new(None))
}

/// Read the held request ID.
fn held_id(holder: &Arc<Mutex<Option<String>>>) -> Option<String> {
    holder.lock().expect("the holder lock must hold").clone()
}

/// Count the open requests of one manager.
fn open_requests(stores: &Stores) -> usize {
    stores
        .manager
        .lock()
        .expect("the manager lock must hold")
        .open_requests()
}

/// Report whether the inbound slot takes a new request.
fn inbound_slot_free(stores: &Stores, kind: LinkKind) -> bool {
    let next = make_point();
    stores
        .manager
        .lock()
        .expect("the manager lock must hold")
        .create_inbound(&next.id, outcome_with(&next, Some(MATERIAL)), "Next", kind)
        .is_ok()
}

/// Report whether the outbound slot takes a new request to the peer.
fn outbound_slot_free(stores: &Stores, peer: &Point, kind: LinkKind) -> bool {
    stores
        .manager
        .lock()
        .expect("the manager lock must hold")
        .create_outbound(&peer.id, outcome_with(peer, Some(MATERIAL)), kind)
        .is_ok()
}

// ---------------------------------------------------------------------------
// Early returns
// ---------------------------------------------------------------------------

/// The end of the flow that runs the production runner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    /// The runner answers a dialer.
    Responder,
    /// The runner dials.
    Initiator,
}

/// The state of the flow at the fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FlowState {
    /// The request waits for the decision of the owner.
    Pending,
    /// The verification runs.
    Verifying,
    /// The runner waits for the acknowledgement of the peer.
    Answer,
}

/// The fault that ends the flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    /// The peer sends a body that decodes as no link message.
    Malformed,
    /// The peer sends a link message that the state does not take.
    Unknown,
    /// A step of the runner fails at this end.
    ///
    /// In the pending state the handshake gave no exporter bytes, so the
    /// start of the verification fails. In the verifying state the
    /// trust file takes no write, so the commit fails.
    Local,
}

/// One row of the table of early returns.
#[derive(Clone, Copy, Debug)]
struct Row {
    kind: LinkKind,
    role: Role,
    state: FlowState,
    fault: Fault,
}

/// Build the table of early returns.
///
/// Every kind, every role, the pending state, and the verifying state
/// take each fault. The two ends that wait for an acknowledgement also
/// take the two faults of the peer in that wait.
fn early_return_rows() -> Vec<Row> {
    let mut rows = Vec::new();
    for kind in [LinkKind::Control, LinkKind::Grant] {
        for role in [Role::Responder, Role::Initiator] {
            for state in [FlowState::Pending, FlowState::Verifying] {
                for fault in [Fault::Malformed, Fault::Unknown, Fault::Local] {
                    rows.push(Row {
                        kind,
                        role,
                        state,
                        fault,
                    });
                }
            }
        }
    }
    for (kind, role) in [
        (LinkKind::Control, Role::Responder),
        (LinkKind::Grant, Role::Initiator),
    ] {
        for fault in [Fault::Malformed, Fault::Unknown] {
            rows.push(Row {
                kind,
                role,
                state: FlowState::Answer,
                fault,
            });
        }
    }
    rows
}

/// Drive the dialer of a row against the production responder.
async fn drive_dialer(io: DuplexStream, target: DeviceId, row: Row) -> Option<Script> {
    let mut script = Script::dial(io, &target, row.kind).await?;
    script.expect(is_info).await?;
    match row.state {
        FlowState::Pending => match row.fault {
            Fault::Malformed => script.send_raw(&UNDECODABLE).await?,
            Fault::Unknown => script.send(&LinkMsg::VerifyStart {}).await?,
            // The allow of the owner fails at the responder.
            Fault::Local => {}
        },
        FlowState::Verifying => {
            script.expect(is_start).await?;
            match (row.kind, row.fault) {
                (_, Fault::Malformed) => script.send_raw(&UNDECODABLE).await?,
                (LinkKind::Control, Fault::Unknown) => {
                    script.send(&LinkMsg::VerifyStart {}).await?
                }
                (LinkKind::Grant, Fault::Unknown) => {
                    script
                        .send(&LinkMsg::link_info("Script", LinkKind::Grant))
                        .await?
                }
                // The pick passes at the responder, and its commit fails.
                (LinkKind::Control, Fault::Local) => {
                    script.expect(is_ok_result).await?;
                    script.send(&LinkMsg::LinkAck { nonce: None }).await?;
                }
                // The pick passes at this dialer. The commit of the
                // responder fails.
                (LinkKind::Grant, Fault::Local) => {
                    script
                        .send(&LinkMsg::VerifyResult {
                            ok: true,
                            reason: None,
                            nonce: Some(LinkNonce::from_bytes(SCRIPT_NONCE)),
                        })
                        .await?;
                }
            }
        }
        FlowState::Answer => {
            script.expect(is_start).await?;
            script.expect(is_ok_result).await?;
            match row.fault {
                Fault::Malformed => script.send_raw(&UNDECODABLE).await?,
                _ => script.send(&LinkMsg::VerifyStart {}).await?,
            }
        }
    }
    Some(script)
}

/// Drive the target of a row against the production initiator.
async fn drive_target(io: DuplexStream, dialer: DeviceId, row: Row) -> Option<Script> {
    let mut script = Script::answer(io, &dialer, row.kind).await?;
    match row.state {
        FlowState::Pending => match row.fault {
            Fault::Malformed => script.send_raw(&UNDECODABLE).await?,
            Fault::Unknown => script.send(&LinkMsg::LinkAck { nonce: None }).await?,
            // The start of the verification fails at the initiator.
            Fault::Local => script.send(&LinkMsg::VerifyStart {}).await?,
        },
        FlowState::Verifying => {
            script.send(&LinkMsg::VerifyStart {}).await?;
            match (row.kind, row.fault) {
                (_, Fault::Malformed) => script.send_raw(&UNDECODABLE).await?,
                (LinkKind::Control, Fault::Unknown) => {
                    script.send(&LinkMsg::VerifyStart {}).await?
                }
                (LinkKind::Grant, Fault::Unknown) => {
                    script
                        .send(&LinkMsg::link_info("Script", LinkKind::Grant))
                        .await?
                }
                // The pick passes at this target. The commit of the
                // initiator fails.
                (LinkKind::Control, Fault::Local) => {
                    script
                        .send(&LinkMsg::VerifyResult {
                            ok: true,
                            reason: None,
                            nonce: None,
                        })
                        .await?;
                }
                // The pick passes at the initiator, and its commit fails.
                (LinkKind::Grant, Fault::Local) => {
                    let nonce = match script.expect(is_ok_result).await? {
                        LinkMsg::VerifyResult { nonce, .. } => nonce,
                        _ => None,
                    };
                    script.send(&LinkMsg::LinkAck { nonce }).await?;
                }
            }
        }
        FlowState::Answer => {
            script.send(&LinkMsg::VerifyStart {}).await?;
            script.expect(is_ok_result).await?;
            match row.fault {
                Fault::Malformed => script.send_raw(&UNDECODABLE).await?,
                _ => script.send(&LinkMsg::VerifyStart {}).await?,
            }
        }
    }
    Some(script)
}

/// Run the production end of a row.
///
/// The owner at the responder allows at once, except in a pending fault
/// of the peer. The person at the end that validates picks the true
/// card when the flow must pass the pick.
async fn run_production_end(
    mut io: DuplexStream,
    stores: &Stores,
    peer: &Point,
    material: Option<[u8; 32]>,
    row: Row,
    created: Arc<Mutex<Option<String>>>,
) {
    let outcome = outcome_with(peer, material);
    let owner_answers = !(row.state == FlowState::Pending && row.fault != Fault::Local);
    let picks = matches!(
        (row.state, row.fault),
        (FlowState::Verifying, Fault::Local) | (FlowState::Answer, _)
    );
    let decide = move |_id: String, _cards: [[u8; 3]; 3], true_index: usize| async move {
        if picks {
            Some(true_index)
        } else {
            std::future::pending().await
        }
    };
    let on_created = move |id: &str| {
        if let Ok(mut held) = created.lock() {
            *held = Some(id.to_string());
        }
    };
    match row.role {
        Role::Responder => {
            let decision = async move {
                if owner_answers {
                    ResponderDecision::Allow
                } else {
                    std::future::pending().await
                }
            };
            let _ = wire::run_responder(
                &mut io,
                outcome,
                "Local",
                &stores.manager,
                decision,
                decide,
                on_created,
            )
            .await;
        }
        Role::Initiator => {
            // The sender stays until the flow ends, so no cancel fires.
            let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
            let _ = wire::run_initiator_with_pick(
                &mut io,
                outcome,
                &peer.id,
                "Local",
                row.kind,
                &stores.manager,
                cancel_rx,
                on_created,
                |_, _| {},
                decide,
            )
            .await;
        }
    }
}

/// Run one row and return every problem of its end.
async fn problems_of(row: Row) -> Vec<String> {
    /// How long a flow may take to end after its fault.
    ///
    /// Every window of the flow is 30 seconds or longer. A flow that
    /// ends inside this bound therefore ended at the fault.
    const ROW_BOUND: Duration = Duration::from_secs(5);

    let local = make_point();
    let peer = make_point();
    let stores = make_stores(&local.id);
    let material = match (row.state, row.fault) {
        (FlowState::Pending, Fault::Local) => None,
        _ => Some(MATERIAL),
    };
    if (row.state, row.fault) == (FlowState::Verifying, Fault::Local) {
        break_file(stores.dir.path(), "trust.json");
    }

    let (local_io, peer_io) = duplex(DUPLEX_SIZE);
    let local_id = local.id.clone();
    let script = tokio::spawn(async move {
        match row.role {
            Role::Responder => drive_dialer(peer_io, local_id, row).await,
            Role::Initiator => drive_target(peer_io, local_id, row).await,
        }
    });
    let created = id_holder();
    let returned = tokio::time::timeout(
        ROW_BOUND,
        run_production_end(
            local_io,
            &stores,
            &peer,
            material,
            row,
            Arc::clone(&created),
        ),
    )
    .await
    .is_ok();
    script.abort();
    let _ = script.await;

    let mut problems = Vec::new();
    let Some(id) = held_id(&created) else {
        problems.push("the flow never created its request".to_string());
        return problems;
    };
    if !returned {
        problems.push(format!("the flow still ran after {ROW_BOUND:?}"));
    }
    let state = stores
        .manager
        .lock()
        .expect("the manager lock must hold")
        .find(&id)
        .map(|request| request.state);
    if state.is_some_and(|state| state.is_open()) {
        problems.push(format!("the request stays {state:?}"));
    }
    let open = open_requests(&stores);
    if open != 0 {
        problems.push(format!("{open} request(s) stay open"));
    }
    let free = match row.role {
        Role::Responder => inbound_slot_free(&stores, row.kind),
        Role::Initiator => outbound_slot_free(&stores, &peer, row.kind),
    };
    if !free {
        problems.push("the slot of the direction takes no new request".to_string());
    }
    problems
}

/// Every early return ends its request at once and frees its slot.
///
/// The table holds both kinds, both roles, and every state of a request.
/// Each row ends the flow with one fault. The peer sends a body that
/// decodes as no message, or a message that the state does not take.
/// Or a step fails at this end. After the end the request is no longer
/// open, and the manager holds no open request. The slot of the
/// direction then takes a new request. The flow ends inside a bound
/// that is shorter than every window.
///
/// Falsification: create the request guard disarmed in
/// `RequestGuard::arm` of `lptr-trust/src/wire.rs`. The rows that end
/// at an early return then keep their requests, and the case goes RED.
#[tokio::test]
async fn guard_ends_request_on_every_early_return() {
    let mut failures = Vec::new();
    for row in early_return_rows() {
        for problem in problems_of(row).await {
            failures.push(format!("{row:?}: {problem}"));
        }
    }
    assert!(
        failures.is_empty(),
        "every early return must end its request at once:\n{}",
        failures.join("\n")
    );
}

// ---------------------------------------------------------------------------
// Read bounds
// ---------------------------------------------------------------------------

/// A flow at this end of one bound case.
struct BoundCase {
    /// The stores of this end.
    stores: Stores,
    /// The peer of this end.
    peer: Point,
    /// The request ID of the flow.
    created: Arc<Mutex<Option<String>>>,
    /// The flow under test.
    flow: tokio::task::JoinHandle<()>,
    /// The end that the case drives. The task keeps the connection open.
    script: tokio::task::JoinHandle<Option<Script>>,
}

impl BoundCase {
    /// Report whether the request of the flow is open.
    fn request_open(&self) -> bool {
        let Some(id) = held_id(&self.created) else {
            return false;
        };
        self.stores
            .manager
            .lock()
            .expect("the manager lock must hold")
            .find(&id)
            .is_some_and(|request| request.state.is_open())
    }

    /// Stop both tasks of the case.
    async fn stop(self) {
        self.flow.abort();
        let _ = self.flow.await;
        self.script.abort();
        let _ = self.script.await;
    }
}

/// Start a responder whose peer goes silent in the given state.
///
/// With `owner_allows` the owner allows at once. The flow then reaches
/// the verification of the grant kind, where it waits for the result
/// of the peer. Without it the owner never answers, and the flow waits
/// for the owner in the pending state.
fn start_silent_responder(owner_allows: bool) -> BoundCase {
    let local = make_point();
    let peer = make_point();
    let stores = make_stores(&local.id);
    let (local_io, peer_io) = duplex(DUPLEX_SIZE);
    let target = local.id.clone();
    let script = tokio::spawn(async move {
        let mut script = Script::dial(peer_io, &target, LinkKind::Grant).await?;
        script.expect(is_info).await?;
        if owner_allows {
            script.expect(is_start).await?;
        }
        // The peer sends nothing more and keeps the stream open.
        Some(script)
    });
    let created = id_holder();
    let holder = Arc::clone(&created);
    let manager = Arc::clone(&stores.manager);
    let outcome = outcome_with(&peer, Some(MATERIAL));
    let flow = tokio::spawn(async move {
        let mut io = local_io;
        let decision = async move {
            if owner_allows {
                ResponderDecision::Allow
            } else {
                std::future::pending().await
            }
        };
        let _ = wire::run_responder(
            &mut io,
            outcome,
            "Local",
            &manager,
            decision,
            |_id, _cards, _true_index| async move { None },
            move |id: &str| {
                if let Ok(mut held) = holder.lock() {
                    *held = Some(id.to_string());
                }
            },
        )
        .await;
    });
    BoundCase {
        stores,
        peer,
        created,
        flow,
        script,
    }
}

/// A listed request has its decision entry.
///
/// The responder creates the inbound request and registers its
/// decision entry in one lock of the link manager. A lister that reads
/// the requests of the manager therefore never sees a request before
/// its entry. The case holds the registration for a moment. A lister
/// reads the requests the whole time, as `grant requests` does. It then
/// looks the first listed request up in the entries, as `grant allow`
/// does. The listed request has its entry.
///
/// Falsification: in `respond`, call `on_request_created` after the
/// lock of the link manager ended. The lister then sees the request
/// during the hold, with no entry, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listed_request_has_its_decision_entry() {
    let local = make_point();
    let peer = make_point();
    let stores = make_stores(&local.id);
    let (local_io, peer_io) = duplex(DUPLEX_SIZE);
    let target = local.id.clone();
    let script = tokio::spawn(async move {
        let mut script = Script::dial(peer_io, &target, LinkKind::Control).await?;
        script.expect(is_info).await?;
        Some(script)
    });
    // The decision entries, as the registry of a Service holds them.
    let entries: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let registered = Arc::clone(&entries);
    let manager = Arc::clone(&stores.manager);
    let outcome = outcome_with(&peer, Some(MATERIAL));
    let flow = tokio::spawn(async move {
        let mut io = local_io;
        let _ = wire::run_responder(
            &mut io,
            outcome,
            "Local",
            &manager,
            std::future::pending::<ResponderDecision>(),
            |_id, _cards, _true_index| async move { None },
            move |id: &str| {
                // The hold widens the window between the request and
                // its entry.
                std::thread::sleep(Duration::from_millis(200));
                registered
                    .lock()
                    .expect("the entries lock must hold")
                    .push(id.to_string());
            },
        )
        .await;
    });
    let manager = Arc::clone(&stores.manager);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let (listed, found) = loop {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the request must appear in the list"
        );
        // A held lock is a list that waits; the lister tries again.
        let listed = match manager.try_lock() {
            Ok(mgr) => mgr
                .inbound_requests()
                .first()
                .map(|request| request.id_hex()),
            Err(_) => None,
        };
        if let Some(id) = listed {
            let found = entries
                .lock()
                .expect("the entries lock must hold")
                .contains(&id);
            break (id, found);
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    };
    flow.abort();
    script.abort();
    let _ = flow.await;
    let _ = script.await;
    assert!(found, "the listed request {listed} has its decision entry");
}

/// A poisoned link manager still serves a responder flow.
///
/// A thread panics while it holds the lock of the link manager. The
/// lock is then poisoned. The responder flow takes the state as it is,
/// creates the inbound request, and lists it. One panic under the lock
/// thus never stops every later ceremony.
///
/// Falsification: in `respond`, let a poisoned lock end the flow with
/// an error, as before. The request then never appears, and the case
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poisoned_manager_still_serves_a_responder() {
    let local = make_point();
    let peer = make_point();
    let stores = make_stores(&local.id);
    let poison = {
        let manager = Arc::clone(&stores.manager);
        std::thread::spawn(move || {
            let _held = manager.lock().expect("the first lock must hold");
            panic!("a panic under the manager lock");
        })
    };
    assert!(poison.join().is_err(), "the thread must panic");
    assert!(stores.manager.lock().is_err(), "the lock must be poisoned");
    let (local_io, peer_io) = duplex(DUPLEX_SIZE);
    let target = local.id.clone();
    let script = tokio::spawn(async move {
        let mut script = Script::dial(peer_io, &target, LinkKind::Control).await?;
        script.expect(is_info).await?;
        Some(script)
    });
    let manager = Arc::clone(&stores.manager);
    let outcome = outcome_with(&peer, Some(MATERIAL));
    let flow = tokio::spawn(async move {
        let mut io = local_io;
        let _ = wire::run_responder(
            &mut io,
            outcome,
            "Local",
            &manager,
            std::future::pending::<ResponderDecision>(),
            |_id, _cards, _true_index| async move { None },
            |_id: &str| {},
        )
        .await;
    });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let listed = loop {
        let listed = stores
            .manager
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .inbound_requests()
            .len();
        if listed == 1 || tokio::time::Instant::now() >= deadline {
            break listed;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    flow.abort();
    script.abort();
    let _ = flow.await;
    let _ = script.await;
    assert_eq!(
        listed, 1,
        "the flow lists its request under the poisoned lock"
    );
}

/// A request whose decision entry fails leaves the manager at once.
///
/// The responder creates the inbound request. The registration of its
/// decision entry fails. The flow then cancels the request under the
/// same lock of the link manager, and it ends with the error. The
/// manager lists no inbound request after the flow. No `grant allow`
/// thus meets a listed request that has no entry.
///
/// Falsification: in `respond`, keep the request when
/// `on_request_created` fails. The list then holds the request, and the
/// count assertion goes RED.
#[tokio::test]
async fn a_failed_decision_entry_cancels_the_request() {
    let local = make_point();
    let peer = make_point();
    let stores = make_stores(&local.id);
    let (local_io, peer_io) = duplex(DUPLEX_SIZE);
    let target = local.id.clone();
    let script = tokio::spawn(async move {
        let mut script = Script::dial(peer_io, &target, LinkKind::Control).await?;
        script.expect(is_info).await?;
        Some(script)
    });
    let manager = Arc::clone(&stores.manager);
    let outcome = outcome_with(&peer, Some(MATERIAL));
    let mut io = local_io;
    let flow = wire::run_responder_with_verify_hook(
        &mut io,
        outcome,
        "Local",
        &manager,
        std::future::pending::<ResponderDecision>(),
        |_id, _cards, _true_index| async move { None },
        |_id: &str| {
            Err(lptr_trust::TrustError::Io {
                context: "register the decision entry".to_string(),
                source: std::io::Error::other("poisoned"),
            })
        },
        |_id, _triple| {},
        || async {},
        || async { Ok(()) },
    )
    .await;
    script.abort();
    let _ = script.await;
    let error = flow
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default();
    assert!(
        error.contains("register the decision entry"),
        "the flow ends with the error of the registration: {error:?}"
    );
    let listed = manager
        .lock()
        .expect("the manager lock must hold")
        .inbound_requests()
        .len();
    assert_eq!(listed, 0, "the cancelled request leaves the list");
}

/// A panic in the decision entry cancels the request and keeps the gate.
///
/// The responder creates the inbound request. The registration of its
/// decision entry panics under the lock of the link manager. The flow
/// then cancels the request, gives the lock back unpoisoned, and goes
/// on with the panic. The manager lists no request after the flow, and
/// the gate of the Service still admits a link. A later responder then
/// lists its own request.
///
/// Falsification: in `respond`, keep the request when the callback
/// panics. The list then holds the request, and the count assertion
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_panic_in_the_decision_entry_cancels_the_request() {
    let local = make_point();
    let stores = make_stores(&local.id);
    let gate = lptr_trust::TrustLinkGate::new(Arc::clone(&stores.manager));
    assert!(gate.may_link_now(), "the gate admits a link at the start");

    // The first responder: its decision entry panics.
    let peer = make_point();
    let (local_io, peer_io) = duplex(DUPLEX_SIZE);
    let target = local.id.clone();
    let script = tokio::spawn(async move {
        let mut script = Script::dial(peer_io, &target, LinkKind::Control).await?;
        script.expect(is_info).await?;
        Some(script)
    });
    let manager = Arc::clone(&stores.manager);
    let outcome = outcome_with(&peer, Some(MATERIAL));
    let flow = tokio::spawn(async move {
        let mut io = local_io;
        let _ = wire::run_responder(
            &mut io,
            outcome,
            "Local",
            &manager,
            std::future::pending::<ResponderDecision>(),
            |_id, _cards, _true_index| async move { None },
            |_id: &str| panic!("a panic in the decision entry"),
        )
        .await;
    });
    let ended = tokio::time::timeout(Duration::from_secs(10), flow)
        .await
        .expect("the flow must end");
    script.abort();
    let _ = script.await;
    assert!(
        ended.as_ref().is_err_and(|error| error.is_panic()),
        "the flow goes on with the panic: {ended:?}"
    );
    let listed = stores
        .manager
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .inbound_requests()
        .len();
    assert_eq!(
        listed, 0,
        "the request of the panicked entry leaves the list"
    );
    assert!(
        stores.manager.lock().is_ok(),
        "the panic leaves the manager lock unpoisoned"
    );
    assert!(
        gate.may_link_now(),
        "the gate admits a link after the panic"
    );

    // A later responder lists its request.
    let next = make_point();
    let (local_io, peer_io) = duplex(DUPLEX_SIZE);
    let target = local.id.clone();
    let script = tokio::spawn(async move {
        let mut script = Script::dial(peer_io, &target, LinkKind::Control).await?;
        script.expect(is_info).await?;
        Some(script)
    });
    let created = id_holder();
    let holder = Arc::clone(&created);
    let manager = Arc::clone(&stores.manager);
    let outcome = outcome_with(&next, Some(MATERIAL));
    let flow = tokio::spawn(async move {
        let mut io = local_io;
        let _ = wire::run_responder(
            &mut io,
            outcome,
            "Local",
            &manager,
            std::future::pending::<ResponderDecision>(),
            |_id, _cards, _true_index| async move { None },
            move |id: &str| {
                if let Ok(mut held) = holder.lock() {
                    *held = Some(id.to_string());
                }
            },
        )
        .await;
    });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let listed = loop {
        let listed: Vec<String> = stores
            .manager
            .lock()
            .expect("the manager lock must hold")
            .inbound_requests()
            .iter()
            .map(|request| request.id_hex())
            .collect();
        if !listed.is_empty() || tokio::time::Instant::now() >= deadline {
            break listed;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    flow.abort();
    script.abort();
    let _ = flow.await;
    let _ = script.await;
    let registered = held_id(&created);
    assert_eq!(
        listed.len(),
        1,
        "the later responder lists its request: {listed:?}"
    );
    assert_eq!(
        Some(listed[0].clone()),
        registered,
        "the listed request is the one of the later responder"
    );
}

/// Start a control initiator whose target goes silent.
///
/// With `target_allows` the target starts the verification and then
/// sends nothing. The flow then waits for the result of the peer.
/// Without it the target never answers, so the flow waits for the
/// owner at the target.
fn start_silent_initiator(target_allows: bool) -> BoundCase {
    let local = make_point();
    let peer = make_point();
    let stores = make_stores(&local.id);
    let (local_io, peer_io) = duplex(DUPLEX_SIZE);
    let dialer = local.id.clone();
    let script = tokio::spawn(async move {
        let mut script = Script::answer(peer_io, &dialer, LinkKind::Control).await?;
        if target_allows {
            script.send(&LinkMsg::VerifyStart {}).await?;
        }
        // The target sends nothing more and keeps the stream open.
        Some(script)
    });
    let created = id_holder();
    let holder = Arc::clone(&created);
    let manager = Arc::clone(&stores.manager);
    let outcome = outcome_with(&peer, Some(MATERIAL));
    let target = peer.id.clone();
    let flow = tokio::spawn(async move {
        let mut io = local_io;
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let _ = wire::run_initiator(
            &mut io,
            outcome,
            &target,
            "Local",
            LinkKind::Control,
            &manager,
            cancel_rx,
            move |id: &str| {
                if let Ok(mut held) = holder.lock() {
                    *held = Some(id.to_string());
                }
            },
            |_, _| {},
        )
        .await;
    });
    BoundCase {
        stores,
        peer,
        created,
        flow,
        script,
    }
}

/// Check one case that must end at the read bound.
async fn assert_ends_at_read_bound(case: BoundCase, free: impl Fn(&BoundCase) -> bool, name: &str) {
    let start = tokio::time::Instant::now();
    tokio::time::sleep(Duration::from_secs(READ_TIMEOUT_SECS - 1)).await;
    assert!(
        case.request_open(),
        "{name}: the request must stay open before the read bound"
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        case.flow.is_finished(),
        "{name}: the flow must end at the read bound, it still ran after {:?}",
        start.elapsed()
    );
    assert!(
        !case.request_open(),
        "{name}: the request must end at the read bound"
    );
    assert_eq!(
        open_requests(&case.stores),
        0,
        "{name}: no request may stay open"
    );
    assert!(free(&case), "{name}: the slot must take a new request");
    case.stop().await;
}

/// Check one case that must keep the pending window.
async fn assert_keeps_pending_window(
    case: BoundCase,
    free: impl Fn(&BoundCase) -> bool,
    name: &str,
) {
    tokio::time::sleep(Duration::from_secs(READ_TIMEOUT_SECS + 1)).await;
    assert!(
        case.request_open() && !case.flow.is_finished(),
        "{name}: a request that waits for the owner must outlive the read bound"
    );
    tokio::time::sleep(Duration::from_secs(
        PENDING_WINDOW_SECS - READ_TIMEOUT_SECS - 2,
    ))
    .await;
    assert!(
        case.request_open(),
        "{name}: the request must stay open inside the pending window"
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        case.flow.is_finished() && !case.request_open(),
        "{name}: the request must end at the pending window"
    );
    assert!(free(&case), "{name}: the slot must take a new request");
    case.stop().await;
}

/// A silent peer frees the slot at the read bound of the flow.
///
/// The first two cases wait for the peer. A responder of the grant kind
/// waits for the result of the dialer. A control initiator waits for
/// the result of the target. Each peer goes silent there. Each request
/// stays open one second before the read bound, and it ends one second
/// after it. The slot of its direction then takes a new request.
///
/// The last two cases wait for the owner at one end. The owner never
/// answers, and the peer is silent too. Each request outlives the read
/// bound and ends at the pending window.
///
/// Falsification: give the verification wait of the grant responder the
/// pending window in `run_grant_responder` of `lptr-trust/src/wire.rs`.
/// The first case then goes RED. Bound the pending wait of the
/// responder with the read bound. The third case then goes RED.
#[tokio::test(start_paused = true)]
async fn silent_peer_frees_slot_at_read_bound() {
    assert_ends_at_read_bound(
        start_silent_responder(true),
        |case| inbound_slot_free(&case.stores, LinkKind::Grant),
        "the grant responder in the verification",
    )
    .await;
    assert_ends_at_read_bound(
        start_silent_initiator(true),
        |case| outbound_slot_free(&case.stores, &case.peer, LinkKind::Control),
        "the control initiator in the verification",
    )
    .await;
    assert_keeps_pending_window(
        start_silent_responder(false),
        |case| inbound_slot_free(&case.stores, LinkKind::Grant),
        "the responder that waits for its owner",
    )
    .await;
    assert_keeps_pending_window(
        start_silent_initiator(false),
        |case| outbound_slot_free(&case.stores, &case.peer, LinkKind::Control),
        "the initiator that waits for the owner of the target",
    )
    .await;
}

// ---------------------------------------------------------------------------
// The end state of a flow
// ---------------------------------------------------------------------------

/// One way to end a flow.
#[derive(Clone, Copy, Debug)]
enum Way {
    /// The dialer sends `link_cancel` while the owner decides.
    RequesterCancels,
    /// The dialer closes the stream in the verification.
    RequesterCloses,
    /// The dialer closes the stream after a correct pick, before its
    /// `link_ack`.
    RequesterClosesAfterPick,
    /// The owner of the responder never answers.
    OwnerSilent,
    /// The person at the responder picks a wrong card.
    WrongPick,
    /// The owner of the responder denies.
    OwnerDenies,
    /// The control flow links.
    Linked,
    /// The user at the dialer cancels while the target decides.
    UserCancels,
    /// The target closes the stream while its owner decides.
    TargetCloses,
    /// The target sends `link_cancel` while its owner decides.
    TargetSendsCancel,
    /// The target sends `link_cancel` while the person at the dialer of
    /// a grant flow picks.
    TargetSendsCancelAtPick,
    /// The person at the dialer of a grant flow picks no card.
    PickWindowEnds,
    /// The person at the dialer of a grant flow picks a wrong card.
    DialerWrongPick,
    /// The target denies.
    TargetDenies,
    /// The grant flow links.
    GrantLinked,
}

impl Way {
    /// The end of the flow that runs the production runner.
    fn role(self) -> Role {
        match self {
            Way::RequesterCancels
            | Way::RequesterCloses
            | Way::RequesterClosesAfterPick
            | Way::OwnerSilent
            | Way::WrongPick
            | Way::OwnerDenies
            | Way::Linked => Role::Responder,
            _ => Role::Initiator,
        }
    }

    /// The kind of the flow.
    fn kind(self) -> LinkKind {
        match self {
            Way::PickWindowEnds
            | Way::DialerWrongPick
            | Way::GrantLinked
            | Way::TargetSendsCancelAtPick => LinkKind::Grant,
            _ => LinkKind::Control,
        }
    }

    /// The end that the flow must name, and whether the result is an
    /// error.
    fn expected(self) -> (FlowEnd, bool) {
        match self {
            Way::RequesterCancels | Way::UserCancels => (FlowEnd::CancelledByRequester, false),
            Way::RequesterCloses | Way::RequesterClosesAfterPick => (FlowEnd::ClosedByPeer, false),
            // The dialer reads the close before the target answers. The
            // command reads that end as an error.
            Way::TargetCloses => (FlowEnd::ClosedByPeer, true),
            Way::OwnerSilent => (FlowEnd::Expired, false),
            // The dialer of a grant flow reports the expiry as the
            // timeout error.
            Way::PickWindowEnds => (FlowEnd::Expired, true),
            Way::WrongPick | Way::DialerWrongPick => (FlowEnd::Failed, false),
            // The protocol gives the target no cancel, so the dialer
            // ends the flow as a failure.
            Way::TargetSendsCancel | Way::TargetSendsCancelAtPick => (FlowEnd::Failed, false),
            Way::OwnerDenies | Way::TargetDenies => (FlowEnd::Denied, false),
            Way::Linked | Way::GrantLinked => (FlowEnd::Linked, false),
        }
    }
}

/// Drive the peer of one way against the production end.
async fn drive_way_peer(io: DuplexStream, local: DeviceId, way: Way) -> Option<Script> {
    let kind = way.kind();
    match way.role() {
        Role::Responder => {
            let mut script = Script::dial(io, &local, kind).await?;
            script.expect(is_info).await?;
            match way {
                Way::RequesterCancels => script.send(&LinkMsg::LinkCancel {}).await?,
                Way::RequesterCloses => {
                    script.expect(is_start).await?;
                    return None;
                }
                Way::RequesterClosesAfterPick => {
                    script.expect(is_start).await?;
                    script.expect(is_ok_result).await?;
                    return None;
                }
                Way::WrongPick => {
                    script.expect(is_start).await?;
                    script.read().await?;
                }
                Way::Linked => {
                    script.expect(is_start).await?;
                    script.expect(is_ok_result).await?;
                    script.send(&LinkMsg::LinkAck { nonce: None }).await?;
                }
                _ => {}
            }
            Some(script)
        }
        Role::Initiator => {
            let mut script = Script::answer(io, &local, kind).await?;
            match way {
                Way::TargetCloses => return None,
                Way::TargetSendsCancel => script.send(&LinkMsg::LinkCancel {}).await?,
                Way::TargetSendsCancelAtPick => {
                    script.send(&LinkMsg::VerifyStart {}).await?;
                    script.send(&LinkMsg::LinkCancel {}).await?;
                }
                Way::TargetDenies => script.send(&LinkMsg::LinkDeny { reason: None }).await?,
                Way::PickWindowEnds => script.send(&LinkMsg::VerifyStart {}).await?,
                Way::DialerWrongPick => {
                    script.send(&LinkMsg::VerifyStart {}).await?;
                    script.read().await?;
                }
                Way::GrantLinked => {
                    script.send(&LinkMsg::VerifyStart {}).await?;
                    let nonce = match script.expect(is_ok_result).await? {
                        LinkMsg::VerifyResult { nonce, .. } => nonce,
                        _ => None,
                    };
                    script.send(&LinkMsg::LinkAck { nonce }).await?;
                }
                _ => {}
            }
            Some(script)
        }
    }
}

/// Run the production end of one way and return the end of its result.
///
/// An error result gives `None`. The log line then names the end.
async fn run_way(way: Way) -> Option<FlowEnd> {
    let local = make_point();
    let peer = make_point();
    let stores = make_stores(&local.id);
    let (mut io, peer_io) = duplex(DUPLEX_SIZE);
    let local_id = local.id.clone();
    let script = tokio::spawn(drive_way_peer(peer_io, local_id, way));
    let outcome = outcome_with(&peer, Some(MATERIAL));

    // The person answers after the view. A pending answer holds the
    // flow in its state.
    let pick = match way {
        Way::WrongPick | Way::DialerWrongPick => Some(1),
        Way::Linked | Way::GrantLinked | Way::RequesterClosesAfterPick => Some(0),
        _ => None,
    };
    let decide = move |_id: String, _cards: [[u8; 3]; 3], true_index: usize| async move {
        match pick {
            Some(offset) => Some((true_index + offset) % 3),
            None => std::future::pending().await,
        }
    };

    let end = match way.role() {
        Role::Responder => {
            let decision = async move {
                match way {
                    Way::OwnerDenies => ResponderDecision::Deny,
                    Way::RequesterCancels | Way::OwnerSilent => std::future::pending().await,
                    _ => ResponderDecision::Allow,
                }
            };
            wire::run_responder(
                &mut io,
                outcome,
                "Local",
                &stores.manager,
                decision,
                decide,
                |_| {},
            )
            .await
            .ok()
            .map(|result| result.end)
        }
        Role::Initiator => {
            let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
            // The user cancels one second after the start. The other
            // ways keep the sender, so no cancel fires.
            let user = tokio::spawn(async move {
                if matches!(way, Way::UserCancels) {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let _ = cancel_tx.send(());
                } else {
                    std::future::pending::<()>().await;
                    drop(cancel_tx);
                }
            });
            let end = wire::run_initiator_with_pick(
                &mut io,
                outcome,
                &peer.id,
                "Local",
                way.kind(),
                &stores.manager,
                cancel_rx,
                |_| {},
                |_, _| {},
                decide,
            )
            .await
            .ok()
            .map(|result| result.end);
            user.abort();
            let _ = user.await;
            end
        }
    };
    script.abort();
    let _ = script.await;
    end
}

/// The result and the log line name the true end of each flow.
///
/// Each end of a flow runs its ways to the end. At the responder the
/// dialer cancels, or the dialer closes the stream. The dialer can also
/// close the stream after a correct pick, before its `link_ack`. The
/// owner never answers, or the person picks a wrong card. The owner
/// denies, or the flow links. At the initiator the user cancels, or the
/// target closes the stream. The target can also send `link_cancel`,
/// while its owner decides or while the person at a grant dialer picks.
/// The person picks no card, or picks a wrong card. The target denies,
/// or the flow links. A cancel of the target is a failed flow: the
/// protocol gives that end no cancel.
///
/// Each result names its end: cancelled by the requester, closed by
/// the peer, expired, failed, denied, or linked. A close of the stream
/// is no cancel of the requester, also after the pick. Two ends reach
/// the command as an error, so their log line names the end alone.
/// Each flow writes one log line with its role and its end.
///
/// Falsification: name a closed stream as the cancel of the requester
/// in `read_failure_end` of `lptr-trust/src/wire.rs`. The rows of a
/// closed stream then go RED. Name the cancel of the target as the
/// cancel of the requester in `run_initiator_flow`. That row then goes
/// RED too.
#[tokio::test(start_paused = true)]
async fn flow_end_names_the_way() {
    let (lines, _guard) = capture();
    let ways = [
        Way::RequesterCancels,
        Way::RequesterCloses,
        Way::RequesterClosesAfterPick,
        Way::OwnerSilent,
        Way::WrongPick,
        Way::OwnerDenies,
        Way::Linked,
        Way::UserCancels,
        Way::TargetCloses,
        Way::TargetSendsCancel,
        Way::TargetSendsCancelAtPick,
        Way::PickWindowEnds,
        Way::DialerWrongPick,
        Way::TargetDenies,
        Way::GrantLinked,
    ];
    let mut failures = Vec::new();
    for way in ways {
        clear(&lines);
        let (expected, is_error) = way.expected();
        let end = run_way(way).await;
        let wanted = if is_error { None } else { Some(expected) };
        if end != wanted {
            failures.push(format!("{way:?}: the result names {end:?}, not {wanted:?}"));
        }
        let role = match way.role() {
            Role::Responder => "(role responder,",
            Role::Initiator => "(role initiator,",
        };
        let named = format!("end {expected})");
        let logged = lines_with(&lines, &["link flow ended", role, &named]);
        let all = lines_with(&lines, &["link flow ended"]);
        if logged.len() != 1 || all.len() != 1 {
            failures.push(format!(
                "{way:?}: one log line must name {expected}: {all:?}"
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "every flow must name its true end:\n{}",
        failures.join("\n")
    );
}

// ---------------------------------------------------------------------------
// The archived state of a pending end
// ---------------------------------------------------------------------------

/// The archived state of one request, and the state of the most recent
/// request.
///
/// `control status` reads the second value when it gets no request ID.
type Archived = (Option<RequestState>, Option<RequestState>);

/// Read the archived state of one request of a manager.
fn archived(stores: &Stores, created: &Arc<Mutex<Option<String>>>) -> Archived {
    let manager = stores.manager.lock().expect("the manager lock must hold");
    let own = held_id(created).and_then(|id| manager.find(&id).map(|request| request.state));
    let recent = manager.current_or_recent().map(|request| request.state);
    (own, recent)
}

/// Run a responder whose owner denies, or never answers.
///
/// The dialer asks for control and then sends nothing. Without an
/// answer of the owner the pending window ends the request.
async fn responder_pending_end(owner_denies: bool) -> Archived {
    let local = make_point();
    let peer = make_point();
    let stores = make_stores(&local.id);
    let (mut io, peer_io) = duplex(DUPLEX_SIZE);
    let target = local.id.clone();
    let script = tokio::spawn(async move {
        let mut script = Script::dial(peer_io, &target, LinkKind::Control).await?;
        script.expect(is_info).await?;
        Some(script)
    });
    let created = id_holder();
    let holder = Arc::clone(&created);
    let decision = async move {
        if owner_denies {
            ResponderDecision::Deny
        } else {
            std::future::pending().await
        }
    };
    let _ = wire::run_responder(
        &mut io,
        outcome_with(&peer, Some(MATERIAL)),
        "Local",
        &stores.manager,
        decision,
        |_id, _cards, _true_index| std::future::pending::<Option<usize>>(),
        move |id: &str| {
            if let Ok(mut held) = holder.lock() {
                *held = Some(id.to_string());
            }
        },
    )
    .await;
    script.abort();
    let _ = script.await;
    archived(&stores, &created)
}

/// Run an initiator whose target answers the request with a deny.
///
/// `reason` is the reason of the deny. The timeout reason names the
/// end of the pending window at the target.
async fn initiator_pending_end(kind: LinkKind, reason: Option<&'static str>) -> Archived {
    let local = make_point();
    let peer = make_point();
    let stores = make_stores(&local.id);
    let (mut io, peer_io) = duplex(DUPLEX_SIZE);
    let dialer = local.id.clone();
    let script = tokio::spawn(async move {
        let mut script = Script::answer(peer_io, &dialer, kind).await?;
        script
            .send(&LinkMsg::LinkDeny {
                reason: reason.map(str::to_string),
            })
            .await?;
        Some(script)
    });
    let created = id_holder();
    let holder = Arc::clone(&created);
    let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let _ = wire::run_initiator(
        &mut io,
        outcome_with(&peer, Some(MATERIAL)),
        &peer.id,
        "Local",
        kind,
        &stores.manager,
        cancel_rx,
        move |id: &str| {
            if let Ok(mut held) = holder.lock() {
                *held = Some(id.to_string());
            }
        },
        |_, _| {},
    )
    .await;
    script.abort();
    let _ = script.await;
    archived(&stores, &created)
}

/// A pending expiry is archived as an expiry, and a deny as a deny.
///
/// The responder waits for its owner. The owner never answers, so the
/// pending window ends the request. The manager then archives the
/// expired state, and the most recent request reads the same state.
/// `control status` reads that state. An owner that denies gives the
/// denied state.
///
/// The initiator reads the deny of the target. The timeout reason names
/// the end of the pending window at the target. The initiator therefore
/// archives the expired state too. That holds for both kinds. A deny with
/// no reason gives the denied state.
///
/// Falsification: deny the request at the end of the pending window in
/// `respond` of `lptr-trust/src/wire.rs`. The first row then reads the
/// denied state, and the case goes RED. Deny the request on the timeout
/// reason in `run_initiator_flow`. The two rows of the initiator expiry
/// then go RED.
#[tokio::test(start_paused = true)]
async fn a_pending_expiry_is_archived_as_expired() {
    let expired = Some(RequestState::Expired);
    let denied = Some(RequestState::Denied);
    let rows = [
        (
            "the responder at the end of its pending window",
            responder_pending_end(false).await,
            expired,
        ),
        (
            "the responder whose owner denies",
            responder_pending_end(true).await,
            denied,
        ),
        (
            "the control initiator at the expiry of the target",
            initiator_pending_end(LinkKind::Control, Some(wire::REASON_TIMEOUT)).await,
            expired,
        ),
        (
            "the grant initiator at the expiry of the target",
            initiator_pending_end(LinkKind::Grant, Some(wire::REASON_TIMEOUT)).await,
            expired,
        ),
        (
            "the control initiator at the deny of the target",
            initiator_pending_end(LinkKind::Control, None).await,
            denied,
        ),
    ];
    let mut failures = Vec::new();
    for (name, (own, recent), wanted) in rows {
        if own != wanted || recent != wanted {
            failures.push(format!(
                "{name}: the request reads {own:?} and the most recent request {recent:?}, \
                 not {wanted:?}"
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "every pending end must reach the archive as its true state:\n{}",
        failures.join("\n")
    );
}

// ---------------------------------------------------------------------------
// A poisoned failure counter
// ---------------------------------------------------------------------------

/// Poison the lock of one failure counter.
///
/// A thread takes the lock and panics while it holds it. The next lock
/// of the counter then reports the poison.
fn poison(counter: &Arc<Mutex<lptr_trust::store::FailureCounter>>) {
    let held = Arc::clone(counter);
    let _ = std::thread::spawn(move || {
        let _lock = held.lock();
        panic!("the case poisons the lock of the failure counter");
    })
    .join();
}

/// Read the failures of a counter, also through a poisoned lock.
fn failures_of(counter: &Arc<Mutex<lptr_trust::store::FailureCounter>>) -> u32 {
    counter
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .consecutive
}

/// One way to count a failure at the end that validates the pick.
#[derive(Clone, Copy, Debug)]
enum Count {
    /// The client of the control responder gives the pick up.
    ResponderGivesUp,
    /// The person at the control responder picks a wrong card.
    ResponderWrongPick,
    /// The person at the grant dialer answers with no card.
    DialerEmptyPick,
    /// The person at the grant dialer picks a wrong card.
    DialerWrongPick,
    /// The client of the grant dialer goes away with the pick open.
    DialerGivesUp,
    /// The target of the grant flow ends the ceremony first.
    TargetFails,
}

impl Count {
    /// The end of the flow that runs the production runner.
    fn role(self) -> Role {
        match self {
            Count::ResponderGivesUp | Count::ResponderWrongPick => Role::Responder,
            _ => Role::Initiator,
        }
    }
}

/// Run one count with a poisoned counter and return every problem.
///
/// The pick callback poisons the counter of this end first. The flow
/// then counts one failure through that lock.
async fn problems_of_count(count: Count) -> Vec<String> {
    /// How long a flow may take to end after its count.
    const COUNT_BOUND: Duration = Duration::from_secs(5);

    let local = make_point();
    let peer = make_point();
    let stores = make_stores(&local.id);
    let counter = Arc::clone(
        stores
            .manager
            .lock()
            .expect("the manager lock must hold")
            .failure_counter(),
    );
    let (mut io, peer_io) = duplex(DUPLEX_SIZE);
    let local_id = local.id.clone();
    // The pick callback signals the peer after the poison.
    let (poisoned_tx, poisoned_rx) = tokio::sync::oneshot::channel::<()>();
    let script = tokio::spawn(async move {
        match count.role() {
            Role::Responder => {
                let mut script = Script::dial(peer_io, &local_id, LinkKind::Control).await?;
                script.expect(is_info).await?;
                script.expect(is_start).await?;
                script.read().await?;
                Some(script)
            }
            Role::Initiator => {
                let mut script = Script::answer(peer_io, &local_id, LinkKind::Grant).await?;
                script.send(&LinkMsg::VerifyStart {}).await?;
                poisoned_rx.await.ok()?;
                if matches!(count, Count::TargetFails) {
                    script
                        .send(&LinkMsg::VerifyResult {
                            ok: false,
                            reason: None,
                            nonce: None,
                        })
                        .await?;
                }
                Some(script)
            }
        }
    });

    let poisoner = Arc::clone(&counter);
    let decide = move |_id: String, _cards: [[u8; 3]; 3], true_index: usize| async move {
        poison(&poisoner);
        let _ = poisoned_tx.send(());
        match count {
            Count::ResponderWrongPick | Count::DialerWrongPick => Some((true_index + 1) % 3),
            Count::ResponderGivesUp | Count::DialerEmptyPick => None,
            Count::DialerGivesUp | Count::TargetFails => std::future::pending().await,
        }
    };
    let created = id_holder();
    let holder = Arc::clone(&created);
    let on_created = move |id: &str| {
        if let Ok(mut held) = holder.lock() {
            *held = Some(id.to_string());
        }
    };
    let outcome = outcome_with(&peer, Some(MATERIAL));
    let returned = match count.role() {
        Role::Responder => tokio::time::timeout(
            COUNT_BOUND,
            wire::run_responder(
                &mut io,
                outcome,
                "Local",
                &stores.manager,
                async { ResponderDecision::Allow },
                decide,
                on_created,
            ),
        )
        .await
        .is_ok(),
        Role::Initiator => {
            let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
            // The client goes away one second after the start. The pick
            // is open by then.
            let user = tokio::spawn(async move {
                if matches!(count, Count::DialerGivesUp) {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let _ = cancel_tx.send(());
                } else {
                    std::future::pending::<()>().await;
                    drop(cancel_tx);
                }
            });
            let returned = tokio::time::timeout(
                COUNT_BOUND,
                wire::run_initiator_with_pick(
                    &mut io,
                    outcome,
                    &peer.id,
                    "Local",
                    LinkKind::Grant,
                    &stores.manager,
                    cancel_rx,
                    on_created,
                    |_, _| {},
                    decide,
                ),
            )
            .await
            .is_ok();
            user.abort();
            let _ = user.await;
            returned
        }
    };
    script.abort();
    let _ = script.await;

    let mut problems = Vec::new();
    let Some(id) = held_id(&created) else {
        problems.push("the flow never created its request".to_string());
        return problems;
    };
    if !returned {
        problems.push(format!("the flow still ran after {COUNT_BOUND:?}"));
    }
    let failures = failures_of(&counter);
    if failures != 1 {
        problems.push(format!("the counter holds {failures} failures, not 1"));
    }
    let state = stores
        .manager
        .lock()
        .expect("the manager lock must hold")
        .find(&id)
        .map(|request| request.state);
    if state.is_some_and(|state| state.is_open()) {
        problems.push(format!("the request stays {state:?}"));
    }
    let open = open_requests(&stores);
    if open != 0 {
        problems.push(format!("{open} request(s) stay open"));
    }
    // The next request of the direction checks the counter. The case
    // clears the poison first, so the check reads the slot alone.
    counter.clear_poison();
    let free = match count.role() {
        Role::Responder => inbound_slot_free(&stores, LinkKind::Control),
        Role::Initiator => outbound_slot_free(&stores, &peer, LinkKind::Grant),
    };
    if !free {
        problems.push("the slot of the direction takes no new request".to_string());
    }
    problems
}

/// A poisoned counter still counts the failure and ends the request.
///
/// A thread panics while it holds the lock of the failure counter. The
/// end that validates the pick then counts one failure in six ways.
/// The responder of a control flow counts a pick that its client gave
/// up, and a wrong pick. The dialer of a grant flow counts an empty
/// pick and a wrong pick. It also counts a pick that its client gave
/// up, and a failed ceremony of the target.
///
/// Each way counts exactly one failure through the poisoned lock. The
/// request then leaves its open state at once, and the manager holds
/// no open request. The slot of the direction takes a new request.
///
/// Falsification: return an error at the poisoned lock in
/// `record_failure` of `lptr-trust/src/link.rs`. The rows of that call
/// then count nothing, and the case goes RED. Also disarm the guard on
/// a failed transition in `RequestGuard::settle` of
/// `lptr-trust/src/wire.rs`. The requests of those rows then stay open.
#[tokio::test]
async fn a_poisoned_counter_still_counts_and_ends_the_request() {
    let mut failures = Vec::new();
    for count in [
        Count::ResponderGivesUp,
        Count::ResponderWrongPick,
        Count::DialerEmptyPick,
        Count::DialerWrongPick,
        Count::DialerGivesUp,
        Count::TargetFails,
    ] {
        for problem in problems_of_count(count).await {
            failures.push(format!("{count:?}: {problem}"));
        }
    }
    assert!(
        failures.is_empty(),
        "every count must reach the counter and end the request:\n{}",
        failures.join("\n")
    );
}

// ---------------------------------------------------------------------------
// A dropped flow
// ---------------------------------------------------------------------------

/// A flow that its caller drops writes its end line.
///
/// The caller of a runner can drop the flow before its end. The Service
/// does that when a revocation closes the connection, and at the safety
/// bound of a flow. The case drops a responder that waits for its owner.
/// It also drops an initiator that waits for the owner of the target.
///
/// Each drop writes one log line of the flow end with its role and the
/// failed end. The request of the flow ends, and the slot of its
/// direction takes a new request.
///
/// Falsification: mark the log of the flow as written at its creation
/// in `FlowLog::new` of `lptr-trust/src/wire.rs`. A drop then writes
/// no line, and the case goes RED.
#[tokio::test(start_paused = true)]
async fn a_dropped_flow_writes_its_end_line() {
    /// How long the caller runs the flow before the drop.
    const RUN: Duration = Duration::from_secs(5);

    let (lines, _guard) = capture();
    let mut failures = Vec::new();
    for role in [Role::Responder, Role::Initiator] {
        clear(&lines);
        let local = make_point();
        let peer = make_point();
        let stores = make_stores(&local.id);
        let (mut io, peer_io) = duplex(DUPLEX_SIZE);
        let local_id = local.id.clone();
        let script = tokio::spawn(async move {
            match role {
                Role::Responder => {
                    let mut script = Script::dial(peer_io, &local_id, LinkKind::Control).await?;
                    script.expect(is_info).await?;
                    Some(script)
                }
                Role::Initiator => Script::answer(peer_io, &local_id, LinkKind::Control).await,
            }
        });
        let created = id_holder();
        let holder = Arc::clone(&created);
        let on_created = move |id: &str| {
            if let Ok(mut held) = holder.lock() {
                *held = Some(id.to_string());
            }
        };
        let outcome = outcome_with(&peer, Some(MATERIAL));
        let ended = match role {
            Role::Responder => tokio::time::timeout(
                RUN,
                wire::run_responder(
                    &mut io,
                    outcome,
                    "Local",
                    &stores.manager,
                    std::future::pending::<ResponderDecision>(),
                    |_id, _cards, _true_index| std::future::pending::<Option<usize>>(),
                    on_created,
                ),
            )
            .await
            .is_ok(),
            Role::Initiator => {
                let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
                tokio::time::timeout(
                    RUN,
                    wire::run_initiator(
                        &mut io,
                        outcome,
                        &peer.id,
                        "Local",
                        LinkKind::Control,
                        &stores.manager,
                        cancel_rx,
                        on_created,
                        |_, _| {},
                    ),
                )
                .await
                .is_ok()
            }
        };
        script.abort();
        let _ = script.await;

        let role_field = match role {
            Role::Responder => "(role responder,",
            Role::Initiator => "(role initiator,",
        };
        if ended {
            failures.push(format!("{role:?}: the flow ended before the drop"));
        }
        if held_id(&created).is_none() {
            failures.push(format!("{role:?}: the flow never created its request"));
        }
        let named = lines_with(&lines, &["link flow ended", role_field, "end failed)"]);
        let all = lines_with(&lines, &["link flow ended"]);
        if named.len() != 1 || all.len() != 1 {
            failures.push(format!(
                "{role:?}: the drop must write one failed end line: {all:?}"
            ));
        }
        if open_requests(&stores) != 0 {
            failures.push(format!("{role:?}: the request stays open"));
        }
        let free = match role {
            Role::Responder => inbound_slot_free(&stores, LinkKind::Control),
            Role::Initiator => outbound_slot_free(&stores, &peer, LinkKind::Control),
        };
        if !free {
            failures.push(format!("{role:?}: the slot takes no new request"));
        }
    }
    assert!(
        failures.is_empty(),
        "every dropped flow must write its end line:\n{}",
        failures.join("\n")
    );
}

// ---------------------------------------------------------------------------
// The link nonce
// ---------------------------------------------------------------------------

/// Write one short text string of CBOR.
fn put_text(out: &mut Vec<u8>, text: &str) {
    assert!(text.len() < 24, "the helper writes a short text alone");
    out.push(0x60 | text.len() as u8);
    out.extend_from_slice(text.as_bytes());
}

/// The CBOR form of a nonce field in one case.
#[derive(Clone, Copy, Debug)]
enum NonceForm {
    /// An array of numbers, one per byte.
    Array(usize),
    /// A byte string.
    Bytes(usize),
}

/// Write one nonce field in the given form.
fn put_nonce(out: &mut Vec<u8>, form: NonceForm) {
    match form {
        NonceForm::Array(len) => {
            assert!(len < 24, "the helper writes a short array alone");
            out.push(0x80 | len as u8);
            for index in 0..len {
                // Each value stays under 24, so it takes one byte.
                out.push(index as u8);
            }
        }
        NonceForm::Bytes(len) => {
            assert!(len < 24, "the helper writes a short byte string alone");
            out.push(0x40 | len as u8);
            out.extend((0..len).map(|index| index as u8));
        }
    }
}

/// Build the two messages that carry a nonce, with a nonce of one form.
fn messages_with_nonce(form: NonceForm) -> [(&'static str, Vec<u8>); 2] {
    let mut result = vec![0xA3];
    put_text(&mut result, "type");
    put_text(&mut result, "verify_result");
    put_text(&mut result, "ok");
    result.push(0xF5);
    put_text(&mut result, "nonce");
    put_nonce(&mut result, form);

    let mut ack = vec![0xA2];
    put_text(&mut ack, "type");
    put_text(&mut ack, "link_ack");
    put_text(&mut ack, "nonce");
    put_nonce(&mut ack, form);

    [("verify_result", result), ("link_ack", ack)]
}

/// Return the nonce of a decoded message.
fn nonce_of(msg: &LinkMsg) -> Option<[u8; LINK_NONCE_LEN]> {
    match msg {
        LinkMsg::VerifyResult { nonce, .. } | LinkMsg::LinkAck { nonce } => {
            nonce.map(|nonce| *nonce.as_bytes())
        }
        _ => None,
    }
}

/// The link nonce decodes from the array form of 16 numbers alone.
///
/// An array of 16 numbers decodes, in both messages that carry the
/// value. An array of 15 or 17 numbers gives a decode error. A byte
/// string of 16 bytes gives a decode error too, and no decode panics.
/// The encoder writes the array form, so the wire keeps its form.
///
/// Falsification: decode the value through `deserialize_any` with a
/// `visit_bytes` branch in `LinkNonce` of `lptr-trust/src/wire.rs`. The
/// byte string then decodes, and the case goes RED. Encode the value
/// with `serialize_bytes`. The encoder assertion then goes RED.
#[test]
fn link_nonce_forms() {
    let expected: [u8; LINK_NONCE_LEN] = std::array::from_fn(|index| index as u8);
    for (name, body) in messages_with_nonce(NonceForm::Array(LINK_NONCE_LEN)) {
        let msg = wire::decode_msg(&body)
            .unwrap_or_else(|error| panic!("{name}: 16 numbers must decode: {error}"));
        assert_eq!(
            nonce_of(&msg),
            Some(expected),
            "{name}: the value must keep its bytes"
        );
    }

    for form in [
        NonceForm::Array(LINK_NONCE_LEN - 1),
        NonceForm::Array(LINK_NONCE_LEN + 1),
        NonceForm::Bytes(LINK_NONCE_LEN),
    ] {
        for (name, body) in messages_with_nonce(form) {
            let decoded = std::panic::catch_unwind(|| wire::decode_msg(&body));
            match decoded {
                Ok(Err(_)) => {}
                Ok(Ok(msg)) => panic!("{name} {form:?}: the form must not decode: {msg:?}"),
                Err(_) => panic!("{name} {form:?}: the decode must not panic"),
            }
        }
    }

    let nonce = LinkNonce::from_bytes(expected);
    for msg in [
        LinkMsg::VerifyResult {
            ok: true,
            reason: None,
            nonce: Some(nonce),
        },
        LinkMsg::LinkAck { nonce: Some(nonce) },
    ] {
        let body = wire::encode_msg(&msg).expect("the message must encode");
        let value: ciborium::Value =
            ciborium::from_reader(body.as_slice()).expect("the body must be CBOR");
        let field = value
            .as_map()
            .and_then(|map| {
                map.iter()
                    .find(|(key, _)| key.as_text() == Some("nonce"))
                    .map(|(_, value)| value.clone())
            })
            .unwrap_or_else(|| panic!("the message must carry the nonce: {msg:?}"));
        let items = field
            .as_array()
            .unwrap_or_else(|| panic!("the encoder must write the array form: {field:?}"));
        let bytes: Vec<u8> = items
            .iter()
            .map(|item| {
                item.as_integer()
                    .and_then(|number| u8::try_from(number).ok())
                    .unwrap_or_else(|| panic!("each item must be one byte: {item:?}"))
            })
            .collect();
        assert_eq!(bytes, expected, "the array must hold the bytes in order");
    }
}

// ---------------------------------------------------------------------------
// A frame of the requester with the pick
// ---------------------------------------------------------------------------

/// A frame of the dialer that arrives with the pick of the person.
#[derive(Clone, Copy, Debug)]
enum WithPick {
    /// The dialer cancels.
    Cancel,
    /// The dialer sends a body that decodes as no link message.
    Malformed,
    /// The dialer sends a message that the verification does not take.
    Unexpected,
    /// The dialer sends its `link_ack` before the result of the pick.
    EarlyAck,
    /// The dialer closes the link stream and keeps the connection.
    StreamClose,
    /// The dialer ends its side of the connection.
    ConnectionEnd,
}

impl WithPick {
    /// The end that the flow must name.
    fn expected(self) -> FlowEnd {
        match self {
            WithPick::Cancel => FlowEnd::CancelledByRequester,
            WithPick::Malformed | WithPick::Unexpected | WithPick::EarlyAck => FlowEnd::Failed,
            WithPick::StreamClose | WithPick::ConnectionEnd => FlowEnd::ClosedByPeer,
        }
    }

    /// Send the frame of this case.
    async fn send(self, script: &mut Script) -> Option<()> {
        use tokio::io::AsyncWriteExt;
        match self {
            WithPick::Cancel => script.send(&LinkMsg::LinkCancel {}).await,
            WithPick::Malformed => script.send_raw(&UNDECODABLE).await,
            WithPick::Unexpected => script.send(&LinkMsg::VerifyStart {}).await,
            WithPick::EarlyAck => script.send(&LinkMsg::LinkAck { nonce: None }).await,
            WithPick::StreamClose => script.close_stream().await,
            WithPick::ConnectionEnd => script.io.shutdown().await.ok(),
        }
    }
}

/// Run a control responder whose dialer sends one frame with the pick.
///
/// The dialer hands its stream to the pick callback. The callback
/// writes the frame and then returns the true card. The frame and the
/// pick are therefore ready in one poll of the flow. The dialer then
/// reads the flow to its end. It answers a result that admits the link
/// with a valid `link_ack`.
async fn problems_with_pick(case: WithPick, lines: &Lines) -> Vec<String> {
    /// How long the flow and the dialer may run.
    const CASE_BOUND: Duration = Duration::from_secs(5);

    let local = make_point();
    let peer = make_point();
    let stores = make_stores(&local.id);
    let (mut io, peer_io) = duplex(DUPLEX_SIZE);
    let target = local.id.clone();
    let (hand_tx, hand_rx) = tokio::sync::oneshot::channel::<Script>();
    let (back_tx, back_rx) = tokio::sync::oneshot::channel::<Script>();
    let dialer = tokio::spawn(async move {
        let mut script = Script::dial(peer_io, &target, LinkKind::Control).await?;
        script.expect(is_info).await?;
        script.expect(is_start).await?;
        hand_tx.send(script).ok()?;
        let mut script = back_rx.await.ok()?;
        let mut admitted = false;
        while let Some(msg) = script.read().await {
            if is_ok_result(&msg) {
                admitted = true;
                let _ = script.send(&LinkMsg::LinkAck { nonce: None }).await;
            }
        }
        Some(admitted)
    });
    let decide = move |_id: String, _cards: [[u8; 3]; 3], true_index: usize| async move {
        let mut script = hand_rx.await.ok()?;
        // The write ends inside this poll. The frame therefore waits in
        // the stream when the pick leaves this callback.
        let _ = case.send(&mut script).await;
        let _ = back_tx.send(script);
        Some(true_index)
    };
    let created = id_holder();
    let holder = Arc::clone(&created);
    let flow = tokio::time::timeout(
        CASE_BOUND,
        wire::run_responder(
            &mut io,
            outcome_with(&peer, Some(MATERIAL)),
            "Local",
            &stores.manager,
            async { ResponderDecision::Allow },
            decide,
            move |id: &str| {
                if let Ok(mut held) = holder.lock() {
                    *held = Some(id.to_string());
                }
            },
        ),
    )
    .await;
    // The end of this side ends the read loop of the dialer.
    drop(io);
    let admitted = tokio::time::timeout(CASE_BOUND, dialer).await;

    let mut problems = Vec::new();
    let expected = case.expected();
    match flow {
        Err(_) => problems.push(format!("the flow still ran after {CASE_BOUND:?}")),
        Ok(Ok(result)) if result.linked || result.end != expected => problems.push(format!(
            "the result names {} with linked {}, not {expected}",
            result.end, result.linked
        )),
        // An error result names its end in the log line alone.
        Ok(_) => {}
    }
    let named = format!("end {expected})");
    let logged = lines_with(lines, &["link flow ended", "(role responder,", &named]);
    let all = lines_with(lines, &["link flow ended"]);
    if logged.len() != 1 || all.len() != 1 {
        problems.push(format!("one log line must name {expected}: {all:?}"));
    }
    match admitted {
        Ok(Ok(Some(false))) => {}
        Ok(Ok(Some(true))) => problems.push("the dialer read a result that admits it".to_string()),
        other => problems.push(format!("the dialer did not read to the end: {other:?}")),
    }
    if !stores
        .trust
        .lock()
        .expect("the trust lock must hold")
        .is_empty()
    {
        problems.push("the responder wrote a trust record".to_string());
    }
    let Some(id) = held_id(&created) else {
        problems.push("the flow never created its request".to_string());
        return problems;
    };
    let state = stores
        .manager
        .lock()
        .expect("the manager lock must hold")
        .find(&id)
        .map(|request| request.state);
    if state.is_some_and(|state| state.is_open()) {
        problems.push(format!("the request stays {state:?}"));
    }
    if open_requests(&stores) != 0 {
        problems.push("a request stays open".to_string());
    }
    if !inbound_slot_free(&stores, LinkKind::Control) {
        problems.push("the inbound slot takes no new request".to_string());
    }
    problems
}

/// A frame of the requester with the pick names the true end.
///
/// The person at a control responder picks the true card. One frame of
/// the dialer arrives in the same poll, so the pick wins the select. A
/// `link_cancel` then ends the flow as the cancel of the requester. A
/// body that decodes as no message, an unexpected message, and an early
/// `link_ack` are protocol violations. Each ends the flow as failed. A
/// close of the link stream and an end of the connection end it as
/// closed by the peer.
///
/// In each case the responder sends no result that admits the link. The
/// dialer answers such a result with a valid `link_ack`, and it reads
/// none. The responder writes no trust record, and one log line names
/// the end. The request ends, and the inbound slot takes a new one.
///
/// Falsification: in `respond` of `lptr-trust/src/wire.rs`, let the
/// drain after the pick end the flow on a `link_cancel` alone. The
/// three protocol violations then link, and the two closes send a
/// result that admits the link. The case goes RED.
#[tokio::test]
async fn a_frame_with_the_pick_names_its_end() {
    let (lines, _guard) = capture();
    let mut failures = Vec::new();
    for case in [
        WithPick::Cancel,
        WithPick::Malformed,
        WithPick::Unexpected,
        WithPick::EarlyAck,
        WithPick::StreamClose,
        WithPick::ConnectionEnd,
    ] {
        clear(&lines);
        for problem in problems_with_pick(case, &lines).await {
            failures.push(format!("{case:?}: {problem}"));
        }
    }
    assert!(
        failures.is_empty(),
        "every frame with the pick must name its end:\n{}",
        failures.join("\n")
    );
}

// ---------------------------------------------------------------------------
// The expiry of the peer with the pick
// ---------------------------------------------------------------------------

/// The expiry of the target with the pick expires the grant dialer.
///
/// The target starts its verification window first. The person at the
/// dialer picks the true card one second before the window of the
/// dialer ends. The window of the target ends at that moment. Its
/// result with the timeout reason arrives in the same poll as the pick.
/// The pick wins the select, and the result of the peer comes next.
///
/// The dialer ends the flow as expired. The client reads the
/// verification-timeout error, and one log line names the expired end.
/// The counter of the dialer holds one failure, because that end
/// validates the pick. The dialer writes no grant. The request ends,
/// and the outbound slot takes a new one.
///
/// Falsification: in `run_grant_initiator` of `lptr-trust/src/wire.rs`,
/// remove the arm of a failed result from the wait for `link_ack`. The
/// result of the peer is then an unexpected message. The flow ends as
/// failed with no count, and the case goes RED.
#[tokio::test(start_paused = true)]
async fn a_peer_expiry_with_the_pick_expires_the_dialer() {
    /// How long the flow may run after the pick.
    const CASE_BOUND: Duration = Duration::from_secs(5);

    let (lines, _guard) = capture();
    let local = make_point();
    let peer = make_point();
    let stores = make_stores(&local.id);
    let counter = Arc::clone(
        stores
            .manager
            .lock()
            .expect("the manager lock must hold")
            .failure_counter(),
    );
    let (mut io, peer_io) = duplex(DUPLEX_SIZE);
    let dialer = local.id.clone();
    let (hand_tx, hand_rx) = tokio::sync::oneshot::channel::<Script>();
    let (back_tx, back_rx) = tokio::sync::oneshot::channel::<Script>();
    let target = tokio::spawn(async move {
        let mut script = Script::answer(peer_io, &dialer, LinkKind::Grant).await?;
        script.send(&LinkMsg::VerifyStart {}).await?;
        hand_tx.send(script).ok()?;
        // The target holds its stream open until the dialer ends.
        let mut script = back_rx.await.ok()?;
        while script.read().await.is_some() {}
        Some(())
    });
    let decide = move |_id: String, _cards: [[u8; 3]; 3], true_index: usize| async move {
        tokio::time::sleep(Duration::from_secs(VERIFICATION_WINDOW_SECS - 1)).await;
        let mut script = hand_rx.await.ok()?;
        // The write ends inside this poll. The result of the target
        // therefore waits in the stream when the pick leaves.
        script
            .send(&LinkMsg::VerifyResult {
                ok: false,
                reason: Some(wire::REASON_TIMEOUT.to_string()),
                nonce: None,
            })
            .await?;
        let _ = back_tx.send(script);
        Some(true_index)
    };
    let created = id_holder();
    let holder = Arc::clone(&created);
    let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let flow = tokio::time::timeout(
        Duration::from_secs(VERIFICATION_WINDOW_SECS) + CASE_BOUND,
        wire::run_initiator_with_pick(
            &mut io,
            outcome_with(&peer, Some(MATERIAL)),
            &peer.id,
            "Local",
            LinkKind::Grant,
            &stores.manager,
            cancel_rx,
            move |id: &str| {
                if let Ok(mut held) = holder.lock() {
                    *held = Some(id.to_string());
                }
            },
            |_, _| {},
            decide,
        ),
    )
    .await;
    drop(io);
    let _ = tokio::time::timeout(CASE_BOUND, target).await;

    let mut failures = Vec::new();
    match flow {
        Ok(Err(lptr_trust::TrustError::VerificationTimeout)) => {}
        Ok(Err(other)) => failures.push(format!("the flow ends with another error: {other}")),
        Ok(Ok(result)) => failures.push(format!("the flow ends with the result {}", result.end)),
        Err(_) => failures.push("the flow still runs".to_string()),
    }
    let logged = lines_with(
        &lines,
        &["link flow ended", "(role initiator,", "end expired)"],
    );
    let all = lines_with(&lines, &["link flow ended"]);
    if logged.len() != 1 || all.len() != 1 {
        failures.push(format!("one log line must name the expiry: {all:?}"));
    }
    let count = failures_of(&counter);
    if count != 1 {
        failures.push(format!("the counter holds {count} failures, not 1"));
    }
    if !stores
        .trust
        .lock()
        .expect("the trust lock must hold")
        .is_empty()
    {
        failures.push("the dialer wrote a grant".to_string());
    }
    match held_id(&created) {
        None => failures.push("the flow never created its request".to_string()),
        Some(id) => {
            let state = stores
                .manager
                .lock()
                .expect("the manager lock must hold")
                .find(&id)
                .map(|request| request.state);
            if state.is_some_and(|state| state.is_open()) {
                failures.push(format!("the request stays {state:?}"));
            }
        }
    }
    if open_requests(&stores) != 0 {
        failures.push("a request stays open".to_string());
    }
    if !outbound_slot_free(&stores, &peer, LinkKind::Grant) {
        failures.push("the outbound slot takes no new request".to_string());
    }
    assert!(
        failures.is_empty(),
        "the expiry of the peer with the pick must expire the dialer:\n{}",
        failures.join("\n")
    );
}

// ---------------------------------------------------------------------------
// A closed peer at a write
// ---------------------------------------------------------------------------

/// A connection whose peer closes after some frames of this end.
///
/// The wrapper passes the first frames of the runner under test. Each
/// frame ends with one flush. After the last passed frame every write
/// fails with a broken pipe. A write to a peer that closed the stream
/// fails the same way. Reads pass through, so the runner reads every
/// frame that the peer sent before the close.
struct ClosedAfter {
    /// The connection under the wrapper.
    inner: DuplexStream,
    /// The frames that still pass.
    frames: usize,
}

impl ClosedAfter {
    /// Report whether the peer closed the stream.
    fn closed(&self) -> bool {
        self.frames == 0
    }
}

/// The error of a write to a peer that closed the stream.
fn broken_pipe() -> std::io::Error {
    std::io::Error::from(std::io::ErrorKind::BrokenPipe)
}

impl tokio::io::AsyncRead for ClosedAfter {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for ClosedAfter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.closed() {
            return std::task::Poll::Ready(Err(broken_pipe()));
        }
        std::pin::Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.closed() {
            return std::task::Poll::Ready(Err(broken_pipe()));
        }
        let flushed = std::pin::Pin::new(&mut this.inner).poll_flush(cx);
        if let std::task::Poll::Ready(Ok(())) = flushed {
            this.frames -= 1;
        }
        flushed
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// A write of the runner that meets a closed peer.
#[derive(Clone, Copy, Debug)]
enum AtWrite {
    /// The `link_info` of a control responder.
    ResponderInfo,
    /// The `verify_start` of a control responder.
    ControlStart,
    /// The `verify_start` of a grant responder.
    GrantStart,
    /// The result of a correct pick at a control responder.
    ControlResult,
    /// The `link_ack` of a grant responder.
    GrantAck,
    /// The `link_ack` of a control dialer.
    ControlAck,
    /// The result of a correct pick at a grant dialer.
    GrantResult,
    /// The `link_deny` of an owner that denies.
    OwnerDeny,
    /// The `link_deny` of a record that holds the marker of the flow.
    LinkExists,
    /// The result of a wrong pick at a control responder.
    WrongPick,
    /// The result of a pick window that ran out at a control responder.
    PickExpiry,
    /// The result of a wrong pick at a grant dialer.
    DialerWrongPick,
}

impl AtWrite {
    /// The end of the flow that runs the production runner.
    fn role(self) -> Role {
        match self {
            AtWrite::ControlAck | AtWrite::GrantResult | AtWrite::DialerWrongPick => {
                Role::Initiator
            }
            _ => Role::Responder,
        }
    }

    /// The kind of the flow.
    fn kind(self) -> LinkKind {
        match self {
            AtWrite::GrantStart
            | AtWrite::GrantAck
            | AtWrite::GrantResult
            | AtWrite::DialerWrongPick => LinkKind::Grant,
            _ => LinkKind::Control,
        }
    }

    /// The frames of the runner that pass before the close.
    fn passed(self) -> usize {
        match self {
            AtWrite::ResponderInfo => 0,
            AtWrite::ControlStart
            | AtWrite::GrantStart
            | AtWrite::OwnerDeny
            | AtWrite::LinkExists => 1,
            // A responder sends its link_info and its verify_start
            // first. A dialer sends the open frame and its link_info.
            _ => 2,
        }
    }

    /// The end that the flow must name.
    ///
    /// A write that moves the flow on names the close of the peer. A
    /// write that tells the peer an end that the flow reached keeps
    /// that end.
    fn expected(self) -> FlowEnd {
        match self {
            AtWrite::OwnerDeny | AtWrite::LinkExists => FlowEnd::Denied,
            AtWrite::WrongPick | AtWrite::DialerWrongPick => FlowEnd::Failed,
            AtWrite::PickExpiry => FlowEnd::Expired,
            _ => FlowEnd::ClosedByPeer,
        }
    }

    /// The card that the person picks, as an offset from the true card.
    fn pick(self) -> Option<usize> {
        match self {
            AtWrite::ControlResult | AtWrite::GrantResult => Some(0),
            AtWrite::WrongPick | AtWrite::DialerWrongPick => Some(1),
            _ => None,
        }
    }
}

/// Drive the peer of one write case against the production end.
///
/// The peer takes each step that brings the runner to its write. It
/// then reads until the connection ends.
async fn drive_write_peer(io: DuplexStream, local: DeviceId, case: AtWrite) -> Option<()> {
    let kind = case.kind();
    let mut script = match case.role() {
        Role::Responder => Script::dial(io, &local, kind).await?,
        Role::Initiator => {
            let mut script = Script::answer(io, &local, kind).await?;
            script.send(&LinkMsg::VerifyStart {}).await?;
            if kind == LinkKind::Control {
                script
                    .send(&LinkMsg::VerifyResult {
                        ok: true,
                        reason: None,
                        nonce: None,
                    })
                    .await?;
            }
            script
        }
    };
    while let Some(msg) = script.read().await {
        // The dialer of a grant flow admits the link after the start.
        if case.role() == Role::Responder && kind == LinkKind::Grant && is_start(&msg) {
            script
                .send(&LinkMsg::VerifyResult {
                    ok: true,
                    reason: None,
                    nonce: Some(LinkNonce::from_bytes(SCRIPT_NONCE)),
                })
                .await?;
        }
    }
    Some(())
}

/// Run one write case and return every problem of its end.
async fn problems_at_write(case: AtWrite, lines: &Lines) -> Vec<String> {
    /// How long the flow may run.
    const CASE_BOUND: Duration = Duration::from_secs(5);

    let local = make_point();
    let peer = make_point();
    let stores = make_stores(&local.id);
    if matches!(case, AtWrite::LinkExists) {
        stores
            .trust
            .lock()
            .expect("the trust lock must hold")
            .add_grant(&peer.id, &peer.spki, "Peer", 0)
            .expect("the grant must save");
    }
    if matches!(case, AtWrite::PickExpiry) {
        stores
            .manager
            .lock()
            .expect("the manager lock must hold")
            .set_verification_window(Duration::ZERO);
    }
    let (local_io, peer_io) = duplex(DUPLEX_SIZE);
    let mut io = ClosedAfter {
        inner: local_io,
        frames: case.passed(),
    };
    let script = tokio::spawn(drive_write_peer(peer_io, local.id.clone(), case));
    let outcome = outcome_with(&peer, Some(MATERIAL));
    let pick = case.pick();
    let gives_up = matches!(case, AtWrite::PickExpiry);
    let decide = move |_id: String, _cards: [[u8; 3]; 3], true_index: usize| async move {
        match pick {
            Some(offset) => Some((true_index + offset) % 3),
            None if gives_up => None,
            None => std::future::pending().await,
        }
    };
    let returned = match case.role() {
        Role::Responder => {
            let decision = async move {
                if matches!(case, AtWrite::OwnerDeny) {
                    ResponderDecision::Deny
                } else {
                    ResponderDecision::Allow
                }
            };
            tokio::time::timeout(
                CASE_BOUND,
                wire::run_responder(
                    &mut io,
                    outcome,
                    "Local",
                    &stores.manager,
                    decision,
                    decide,
                    |_| {},
                ),
            )
            .await
            .is_ok()
        }
        Role::Initiator => {
            let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
            tokio::time::timeout(
                CASE_BOUND,
                wire::run_initiator_with_pick(
                    &mut io,
                    outcome,
                    &peer.id,
                    "Local",
                    case.kind(),
                    &stores.manager,
                    cancel_rx,
                    |_| {},
                    |_, _| {},
                    decide,
                ),
            )
            .await
            .is_ok()
        }
    };
    drop(io);
    let _ = tokio::time::timeout(CASE_BOUND, script).await;

    let mut problems = Vec::new();
    if !returned {
        problems.push(format!("the flow still ran after {CASE_BOUND:?}"));
    }
    let expected = case.expected();
    let role = match case.role() {
        Role::Responder => "(role responder,",
        Role::Initiator => "(role initiator,",
    };
    let named = format!("end {expected})");
    let logged = lines_with(lines, &["link flow ended", role, &named]);
    let all = lines_with(lines, &["link flow ended"]);
    if logged.len() != 1 || all.len() != 1 {
        problems.push(format!("one log line must name {expected}: {all:?}"));
    }
    if open_requests(&stores) != 0 {
        problems.push("a request stays open".to_string());
    }
    problems
}

/// A closed peer at a write names the true end of the flow.
///
/// The peer closes the stream before one write of the runner, so that
/// write fails with a broken pipe. The case covers each write that
/// moves a flow on. A control responder sends `link_info`,
/// `verify_start`, and the result of a correct pick. A grant responder
/// sends `verify_start` and `link_ack`. A control dialer sends
/// `link_ack`, and a grant dialer sends the result of a correct pick.
/// Each of those flows ends as closed by the peer.
///
/// A write that tells the peer an end that the flow reached keeps that
/// end. The `link_deny` of an owner and of an existing marker keeps the
/// deny. The result of a wrong pick keeps the failure, at both ends
/// that take a pick. The result of a pick window that ran out keeps the
/// expiry. Each flow writes one log line with its role and its end, and
/// no request stays open.
///
/// Falsification: in `lptr-trust/src/wire.rs`, let `write_failed` name
/// every error as failed. The rows of the writes that move a flow on
/// then go RED. Let `report_failed` name a closed peer as closed by the
/// peer. The rows of the reached ends then go RED.
#[tokio::test]
async fn a_closed_peer_at_a_write_names_the_end() {
    let (lines, _guard) = capture();
    let mut failures = Vec::new();
    for case in [
        AtWrite::ResponderInfo,
        AtWrite::ControlStart,
        AtWrite::GrantStart,
        AtWrite::ControlResult,
        AtWrite::GrantAck,
        AtWrite::ControlAck,
        AtWrite::GrantResult,
        AtWrite::OwnerDeny,
        AtWrite::LinkExists,
        AtWrite::WrongPick,
        AtWrite::PickExpiry,
        AtWrite::DialerWrongPick,
    ] {
        clear(&lines);
        for problem in problems_at_write(case, &lines).await {
            failures.push(format!("{case:?}: {problem}"));
        }
    }
    assert!(
        failures.is_empty(),
        "every closed peer at a write must name the true end:\n{}",
        failures.join("\n")
    );
}

// ---------------------------------------------------------------------------
// The end of a grant over a transport without a FIN
// ---------------------------------------------------------------------------

/// A connection whose drop tells the peer nothing.
///
/// The drop forgets the connection under the wrapper, so the peer reads
/// no end of stream. A data plane that removes its socket in silence
/// behaves so. A `shutdown` still reaches the peer as an end of stream:
/// it stands for the close alert that a flow sends on purpose.
struct NoFinOnDrop {
    /// The connection under the wrapper, until the drop.
    inner: Option<DuplexStream>,
}

impl NoFinOnDrop {
    /// The connection under the wrapper.
    fn inner(&mut self) -> std::pin::Pin<&mut DuplexStream> {
        std::pin::Pin::new(
            self.inner
                .as_mut()
                .expect("the connection stays until the drop"),
        )
    }
}

impl Drop for NoFinOnDrop {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            std::mem::forget(inner);
        }
    }
}

impl tokio::io::AsyncRead for NoFinOnDrop {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.get_mut().inner().poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for NoFinOnDrop {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.get_mut().inner().poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.get_mut().inner().poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.get_mut().inner().poll_shutdown(cx)
    }
}

/// A linked grant ends the responder at once over a transport without
/// a FIN.
///
/// Both production runners take part: the responder allows, and the
/// dialer picks the true card. The dialer end of the connection forgets
/// itself on the drop. The verification window is 8 s. The responder
/// must end `linked` within 2 s of the end of the dialer.
///
/// Falsification: remove the close of the stream in
/// `run_grant_initiator` of `lptr-trust/src/wire.rs`. The responder then
/// holds the stream to the end of its window, and the time assertion
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_linked_grant_ends_the_responder_without_a_fin() {
    /// The window of the verification of this case.
    const WINDOW: Duration = Duration::from_secs(8);
    /// The longest time from the end of the dialer to the responder end.
    const END_BOUND: Duration = Duration::from_secs(2);

    let responder_point = make_point();
    let dialer_point = make_point();
    let responder_stores = make_stores(&responder_point.id);
    let dialer_stores = make_stores(&dialer_point.id);
    for stores in [&responder_stores, &dialer_stores] {
        stores
            .manager
            .lock()
            .expect("the manager lock must hold")
            .set_verification_window(WINDOW);
    }
    let (mut responder_io, dialer_io) = duplex(DUPLEX_SIZE);
    let mut dialer_io = NoFinOnDrop {
        inner: Some(dialer_io),
    };
    let responder_outcome = outcome_with(&dialer_point, Some(MATERIAL));
    let dialer_outcome = outcome_with(&responder_point, Some(MATERIAL));
    let responder_manager = Arc::clone(&responder_stores.manager);

    let responder = tokio::spawn(async move {
        let flow = wire::run_responder_with_verify_hook(
            &mut responder_io,
            responder_outcome,
            "Responder",
            &responder_manager,
            async { ResponderDecision::Allow },
            |_id, _cards, _true_index| std::future::pending::<Option<usize>>(),
            |_id: &str| Ok(()),
            |_id, _triple| {},
            || async {},
            || async { Ok(()) },
        )
        .await;
        (std::time::Instant::now(), flow.map(|result| result.end))
    });

    let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let dialer = tokio::time::timeout(
        WINDOW + END_BOUND,
        wire::run_initiator_with_pick(
            &mut dialer_io,
            dialer_outcome,
            &responder_point.id,
            "Dialer",
            LinkKind::Grant,
            &dialer_stores.manager,
            cancel_rx,
            |_| {},
            |_, _| {},
            |_id, _cards, true_index| async move { Some(true_index) },
        ),
    )
    .await;
    let dialer_end = std::time::Instant::now();
    drop(dialer_io);
    let dialer = dialer
        .expect("the dialer ends inside the window")
        .map(|result| result.end);
    assert!(
        matches!(dialer, Ok(FlowEnd::Linked)),
        "the dialer ends linked: {dialer:?}"
    );

    let (responder_end, responder) = tokio::time::timeout(WINDOW + END_BOUND, responder)
        .await
        .expect("the responder ends inside the window")
        .expect("the responder task must not panic");
    let after = responder_end.saturating_duration_since(dialer_end);
    assert!(
        matches!(responder, Ok(FlowEnd::Linked)),
        "the responder ends linked: {responder:?}"
    );
    assert!(
        after < END_BOUND,
        "the responder ends {after:?} after the dialer, not within {END_BOUND:?}"
    );
}
