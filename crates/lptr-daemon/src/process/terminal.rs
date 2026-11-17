//! The terminal capability of the Service.
//!
//! A terminal stream carries the session protocol. The first message of
//! the Controller is one request. The Service decodes it, sets the
//! Controller field from the authenticated peer, and relays the stream
//! to one connection of the session holder. It starts the holder when a
//! request needs one. The Service owns no pty.
//!
//! The Service mirrors the terminal sessions of the holder in its process
//! registry (see [`crate::process::mirror`]). The relay waits for the
//! mirror at the start and at the end of a session. A Controller that
//! reads the start or the end then finds the registry in the same state.
//!
//! The start message of the earlier exec form is no request of the
//! session protocol. The Service refuses it as a protocol violation.
//!
//! A revoke and a removal of a peer close every relayed flow of that
//! peer at once (see [`TerminalService::close_flows_of`]). The holder then
//! lets each client of the peer go, and every terminal session stays. A
//! streamed exec first asks the holder for the end of its child. It
//! carries the last messages of the child to the Controller, and then it
//! closes. A start that went to the holder before the close gets its
//! answer first, so no process of the peer starts after the close.
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use lptr_cap_terminal::client::{HolderConnection, connect, connect_or_start, connect_socket};
use lptr_cap_terminal::holder::HolderError;
use lptr_cap_terminal::session_msg::{
    self, ChildEnd, ControllerInfo, ERR_HOLDER_LOST, ERR_HOLDER_UNAVAILABLE, ERR_HOLDER_VERSION,
    ERR_PROCESS_NOT_FOUND, ERR_RESTART_RUNNING, ERR_RESULT_NOT_FOUND, ERR_SESSION_NOT_FOUND,
    HolderState, MAX_BODY_BYTES, MAX_NAME_BYTES, SessionMsg, ShellEnd, id_selector,
};
use lptr_cap_terminal::spawn::CreditWindow;
use lptr_identity::DeviceId;
use lptr_ipc::ProcessEnd;
use lptr_proto::{INITIAL_STREAM_CREDIT, data_charge};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::watch;

use crate::process::mirror::HolderMirror;
use crate::process::registry::{HolderStop, ProcessRegistry, ProcessStopError};
use crate::{Capability, Provider, StreamEvent, StreamHandle, StreamReceiver, StreamSender};

/// The bound of the write of the request to the holder.
///
/// The holder reads the request right after the `hello` exchange, under
/// its own bound of that read. A write of the request that passes this
/// bound thus meets a stalled holder, and the relay answers
/// `holder_lost`.
///
/// This is the only write bound of the relay. The later writes carry the
/// messages of the Controller. They wait without a time bound. The holder
/// reads no message of a client while its keys wait for room in the pane.
/// The `hello` exchange keeps its own bound in the socket module.
const REQUEST_WRITE_BOUND: Duration = Duration::from_secs(10);

/// The bound of the answer of the holder to a stop or to its list.
const HOLDER_STOP_ANSWER_BOUND: Duration = Duration::from_secs(10);

/// The bound of the wait for the free holder lock after a stop.
const HOLDER_STOP_BOUND: Duration = Duration::from_secs(5);

/// The bound of the wait for the answer of a holder restart.
const HOLDER_RESTART_BOUND: Duration = Duration::from_secs(20);

/// The pause between two tests of the holder lock after a stop.
const HOLDER_STOP_PAUSE: Duration = Duration::from_millis(50);

/// The pause between two connects of a rejoin after a restart of the
/// holder.
const REJOIN_STEP: Duration = Duration::from_millis(50);

/// The error code of a holder that still holds its lock at the end of
/// [`HOLDER_STOP_BOUND`].
pub(crate) const ERR_HOLDER_LOCK: &str = "holder_lock";

/// The terminal capability of one Service.
///
/// The value serves two roles. The provider registry holds it under the
/// terminal capability, so the stream gate admits a terminal stream.
/// The session task then gives that stream to [`TerminalService::serve`].
#[derive(Debug)]
pub struct TerminalService {
    /// The process registry of the Service.
    processes: Arc<ProcessRegistry>,
    /// The data directory of the Service, and of its session holder.
    data_dir: PathBuf,
    /// The binary that runs the session holder.
    holder_exe: Mutex<Option<PathBuf>>,
    /// How a holder starts: the lazy start of the Service, or the socket
    /// unit of systemd.
    activation: HolderActivation,
    /// The mirror of the holder in the process registry.
    mirror: Arc<HolderMirror>,
    /// The restart lock: one restart of the holder runs at a time. A
    /// second restart and a stop in that time get `restart_running`.
    restart_lock: tokio::sync::Mutex<()>,
    /// The open flows of each peer, for a revoke and a removal.
    flows: Arc<Mutex<FlowTable>>,
    /// The hold of an exec start at its hand-over, for a test.
    #[cfg(test)]
    handoff: Mutex<Option<HandoffHold>>,
}

/// The place in the relay where a test holds the start of an exec.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HandoffPoint {
    /// The holder connection is open, and the request waits for its
    /// admission.
    BeforeAdmit,
    /// The request went to the holder, and the relay did not read the
    /// answer yet.
    AfterWrite,
    /// The relay read the exit of a streamed child, and it did not send
    /// the exit to the Controller yet.
    ExitSend,
}

/// A hold of the exec start at one place of the relay, for a test.
#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct HandoffHold {
    /// The place of the hold.
    pub(crate) point: HandoffPoint,
    /// The relay notifies this when it reaches the place.
    pub(crate) reached: Arc<tokio::sync::Notify>,
    /// The relay waits at the place until the test notifies this.
    pub(crate) release: Arc<tokio::sync::Notify>,
}

/// How the session holder of a Service starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HolderActivation {
    /// The Service starts the holder at the first request that needs one.
    Lazy,
    /// The socket unit of systemd starts the holder at the first connect.
    /// The Service never starts a holder itself.
    Socket,
}

impl HolderActivation {
    /// The form that the variable of the Service unit names.
    ///
    /// `lptr.service` sets the variable to `socket`. Every other value,
    /// and no value, keeps the lazy start. That covers `service run` by
    /// hand, macOS, and a host without a user manager.
    pub fn from_env() -> Self {
        use lptr_cap_terminal::holder::activation::{
            SERVICE_ACTIVATION_SOCKET, SERVICE_ACTIVATION_VAR,
        };
        match std::env::var_os(SERVICE_ACTIVATION_VAR) {
            Some(value) if value == SERVICE_ACTIVATION_SOCKET => Self::Socket,
            _ => Self::Lazy,
        }
    }
}

/// The open flows of the relay, by peer.
///
/// Each terminal stream holds one entry from its hand-over until its
/// end. The drop of the [`FlowEntry`] removes it, so the stream cap of a
/// Session bounds the entries of one peer.
#[derive(Debug)]
struct FlowTable {
    /// The key of the next entry. No two entries share a key.
    next: u64,
    /// The close signal of each open flow, by peer and key.
    open: HashMap<DeviceId, HashMap<u64, FlowSignal>>,
    /// The flows in flight that a close reached and that did not end
    /// yet, by peer (see [`FlowSignal::in_flight`]).
    closing: HashMap<DeviceId, HashSet<u64>>,
    /// A count that rises at the end of each flow, for a wait.
    ended: watch::Sender<u64>,
}

impl Default for FlowTable {
    fn default() -> Self {
        Self {
            next: 0,
            open: HashMap::new(),
            closing: HashMap::new(),
            ended: watch::channel(0).0,
        }
    }
}

/// The signals of one open flow in the flow table.
#[derive(Debug)]
struct FlowSignal {
    /// The close signal of the flow.
    close: watch::Sender<bool>,
    /// Whether the flow is in flight. Its request starts a process, and
    /// the holder did not answer the start yet. Or its exec child runs,
    /// or the last message of its child did not leave yet. A close waits
    /// for such a flow.
    in_flight: Arc<AtomicBool>,
}

/// The entry of one open flow in the flow table.
///
/// The drop removes the entry. Every end of a flow therefore leaves the
/// table. A panic and an abort of the task of the flow do so too.
#[derive(Debug)]
pub(crate) struct FlowEntry {
    /// The table that holds the entry.
    table: Arc<Mutex<FlowTable>>,
    /// The peer of the flow.
    peer: DeviceId,
    /// The key of the entry.
    key: u64,
    /// The close signal of the flow.
    closed: watch::Receiver<bool>,
    /// Whether the flow is in flight. The relay sets it.
    in_flight: Arc<AtomicBool>,
}

impl FlowEntry {
    /// Wait until a revoke or a removal closes the flow.
    pub(crate) async fn closed(&self) {
        crate::session_lifecycle::wait_for_cancel(self.closed.clone()).await;
    }

    /// Admit the request of the flow to the holder.
    ///
    /// The answer is false when a close reached the flow first. The
    /// request then never goes out. A request that starts a process puts
    /// the flow in flight.
    ///
    /// One lock of the flow table holds the check and the mark. A close
    /// takes the same lock (see [`TerminalService::close_flows_of`]). The
    /// close can come first: then no process starts. Else the close finds
    /// the flow in flight and waits for the answer of the start. No start
    /// of the peer thus passes a revoke or a removal unseen.
    pub(crate) fn admit(&self, starts: bool) -> bool {
        let table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        let open = table
            .open
            .get(&self.peer)
            .is_some_and(|flows| flows.contains_key(&self.key));
        if open && starts {
            self.in_flight.store(true, Ordering::SeqCst);
        }
        open
    }

    /// Record whether the flow is in flight now.
    ///
    /// A close waits only for a flow in flight. Such a flow first reads
    /// the answer of its start. A streamed exec then carries the end of
    /// its child.
    ///
    /// The relay calls this after the send of a body, and only for a flow
    /// that goes on. A flow that ends keeps its mark until the drop of
    /// its entry. A close thus also waits for its last body and for the
    /// close of its stream.
    pub(crate) fn set_in_flight(&self, in_flight: bool) {
        self.in_flight.store(in_flight, Ordering::SeqCst);
    }
}

impl Drop for FlowEntry {
    fn drop(&mut self) {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(flows) = table.open.get_mut(&self.peer) {
            flows.remove(&self.key);
            if flows.is_empty() {
                table.open.remove(&self.peer);
            }
        }
        if let Some(flows) = table.closing.get_mut(&self.peer) {
            flows.remove(&self.key);
            if flows.is_empty() {
                table.closing.remove(&self.peer);
            }
        }
        table
            .ended
            .send_modify(|count| *count = count.wrapping_add(1));
    }
}

/// A task that ends when the value drops.
///
/// The relay owns its reader and its writer this way. A relay that ends
/// on any path, also by the drop of its future, closes the holder
/// connection.
#[derive(Debug)]
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl TerminalService {
    /// Build the capability for the user of this process.
    ///
    /// The login shell of that user comes from its passwd entry. The
    /// Service reads it once at its start. The session holder runs from
    /// the binary of this process, in `data_dir`.
    pub fn new(processes: Arc<ProcessRegistry>, data_dir: PathBuf) -> Self {
        let mirror = Arc::new(HolderMirror::new(Arc::clone(&processes), data_dir.clone()));
        Self {
            processes,
            data_dir,
            holder_exe: Mutex::new(std::env::current_exe().ok()),
            activation: HolderActivation::from_env(),
            mirror,
            restart_lock: tokio::sync::Mutex::new(()),
            flows: Arc::new(Mutex::new(FlowTable::default())),
            #[cfg(test)]
            handoff: Mutex::new(None),
        }
    }

    /// Hold the next exec starts of the relay at one place, for a test.
    #[cfg(test)]
    pub(crate) fn hold_exec_start(&self, hold: HandoffHold) {
        *self.handoff.lock().unwrap_or_else(PoisonError::into_inner) = Some(hold);
    }

    /// Wait at one place of the relay while a test holds an exec start
    /// there.
    #[cfg(test)]
    async fn hold_at(&self, point: HandoffPoint, request: &SessionMsg) {
        if !matches!(request, SessionMsg::ExecStart { .. }) {
            return;
        }
        let hold = self
            .handoff
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(hold) = hold.filter(|hold| hold.point == point) {
            hold.reached.notify_one();
            hold.release.notified().await;
        }
    }

    /// Close every relayed flow of one peer at once.
    ///
    /// A grant revocation and a removal of the peer call this while they
    /// hold the trust lock. The gate hands a stream over under the same
    /// lock (see [`TerminalService::serve`]). The call therefore closes
    /// every flow that the removed grant admitted.
    ///
    /// Each flow closes its stream and its holder connection. The holder
    /// then lets that client go and frees the size rule. Every terminal
    /// session stays, and so does every asynchronous child: its flow
    /// ended at its start. No later message of the peer reaches the
    /// holder.
    ///
    /// A flow in flight reads the answer of its start first. A streamed
    /// exec asks the holder for the end of its child. The group rule
    /// ends it: SIGTERM, then SIGKILL. The flow carries the output and
    /// the end of the child to the Controller, and then it closes. An
    /// asynchronous child whose start the close met ends by the same
    /// rule. A new terminal session stays. The end bound of a process
    /// bounds that work. [`TerminalService::wait_flows_closed`] waits for
    /// those flows.
    ///
    /// Lock order: the flow table alone. The relay admits a request
    /// under the same lock (see [`FlowEntry::admit`]).
    ///
    /// The answer is the number of flows that the call closed.
    pub fn close_flows_of(&self, peer: &DeviceId) -> usize {
        let mut table = self.flows.lock().unwrap_or_else(PoisonError::into_inner);
        Self::close_flows_locked(&mut table, peer)
    }

    /// Close every relayed flow of one peer, and count the synchronous
    /// exec children of the peer at that moment.
    ///
    /// A grant revocation calls this in place of
    /// [`TerminalService::close_flows_of`]. The close is the same. The
    /// answer is the count of [`ProcessRegistry::sync_children_of`] for
    /// the peer: the running synchronous exec children that the holder
    /// reports. The close ends each of them.
    ///
    /// Lock order: the flow table, then the mirror of the process
    /// registry. One take of the flow table holds the count and the
    /// close. No request of the peer is admitted in between. No other
    /// path holds both locks.
    pub fn close_flows_counting(&self, peer: &DeviceId) -> usize {
        let mut table = self.flows.lock().unwrap_or_else(PoisonError::into_inner);
        let children = self.processes.sync_children_of(&peer.full());
        Self::close_flows_locked(&mut table, peer);
        children
    }

    /// Close every relayed flow of one peer under the lock of the flow
    /// table (see [`TerminalService::close_flows_of`]).
    fn close_flows_locked(table: &mut FlowTable, peer: &DeviceId) -> usize {
        let flows = table.open.remove(peer).unwrap_or_default();
        // The receivers keep the last value after the drop of the sender,
        // so each flow still reads the close.
        for signal in flows.values() {
            signal.close.send_replace(true);
        }
        let closed = flows.len();
        let draining: HashSet<u64> = flows
            .iter()
            .filter(|(_, signal)| signal.in_flight.load(Ordering::SeqCst))
            .map(|(key, _)| *key)
            .collect();
        if !draining.is_empty() {
            table
                .closing
                .entry(peer.clone())
                .or_default()
                .extend(draining);
        }
        if closed > 0 {
            tracing::debug!(
                peer = %peer.short(),
                flows = closed,
                "the service closed the terminal flows of the peer"
            );
        }
        closed
    }

    /// Wait until every flow of a peer in flight, that a close reached,
    /// has ended.
    ///
    /// A revoke calls this after [`TerminalService::close_flows_of`]. A
    /// start of the peer then gets its answer before the Session closes.
    /// A streamed exec also carries the end of its child first. Every other flow
    /// closes at once, and the wait takes no account of it. The answer is
    /// true when no such flow stands, and false at the deadline.
    pub async fn wait_flows_closed(&self, peer: &DeviceId, deadline: tokio::time::Instant) -> bool {
        let mut ended = self
            .flows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ended
            .subscribe();
        loop {
            let open = self
                .flows
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .closing
                .contains_key(peer);
            if !open {
                return true;
            }
            match tokio::time::timeout_at(deadline, ended.changed()).await {
                Ok(Ok(())) => {}
                // The table stands while this Service runs, so only the
                // deadline ends the wait.
                _ => return false,
            }
        }
    }

    /// Enter one flow of a peer in the flow table.
    ///
    /// The agent capability enters each of its streams here too. A revoke
    /// then closes the attach of an Agent session as it closes a terminal
    /// attach.
    pub(crate) fn open_flow(&self, peer: &DeviceId) -> FlowEntry {
        let (close, closed) = watch::channel(false);
        let in_flight = Arc::new(AtomicBool::new(false));
        let mut table = self.flows.lock().unwrap_or_else(PoisonError::into_inner);
        let key = table.next;
        table.next = table.next.wrapping_add(1);
        table.open.entry(peer.clone()).or_default().insert(
            key,
            FlowSignal {
                close,
                in_flight: Arc::clone(&in_flight),
            },
        );
        FlowEntry {
            table: Arc::clone(&self.flows),
            peer: peer.clone(),
            key,
            closed,
            in_flight,
        }
    }

    /// Set the binary that runs the session holder.
    ///
    /// The Service starts the holder from its own binary. A Service that
    /// runs inside another program, such as a test, names the `lptr`
    /// binary here.
    pub fn set_holder_exe(&self, exe: PathBuf) {
        *self
            .holder_exe
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(exe);
    }

    /// The binary that runs the session holder, when one is known.
    fn holder_exe(&self) -> Option<PathBuf> {
        self.holder_exe
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The process registry that this capability writes.
    pub fn processes(&self) -> &Arc<ProcessRegistry> {
        &self.processes
    }

    /// Bring the mirror of the holder up to date before a read of the
    /// registry.
    ///
    /// A running feed keeps the mirror, and the call returns at once.
    /// Without one, the call reads the list of a running holder. It
    /// never starts a holder. After a restart of the Service the first
    /// call thus rebuilds the mirror.
    pub async fn refresh_mirror(&self) {
        self.mirror.ensure().await;
    }

    /// Serve one gated stream of a peer.
    ///
    /// The Service runs its authorization gate before this call. `name`
    /// is the display name of the peer in the trust store. The task ends
    /// with the stream.
    ///
    /// The first message must be a request of the session protocol. The
    /// request goes to the session holder. Every other first message is
    /// a protocol violation, and the Session closes. The start message of
    /// the earlier exec form is such a message: no Controller reaches
    /// that form.
    ///
    /// The call enters the flow in the flow table before it returns. The
    /// gate calls it under the trust lock, so a revoke of the peer finds
    /// the flow (see [`TerminalService::close_flows_of`]). A closed flow
    /// ends at once: before its first message, or during its relay.
    pub fn serve(self: &Arc<Self>, handle: StreamHandle, peer: DeviceId, name: String) {
        let service = Arc::clone(self);
        let flow = self.open_flow(&peer);
        tokio::spawn(async move {
            // The two halves of the stream come apart here. The relay
            // then waits for a send and reads the stream at the same
            // time.
            let (sender, mut receiver) = handle.split();
            // The credit that the Controller gave before its request.
            let mut credit = 0u32;
            let first = async {
                loop {
                    match receiver.recv().await {
                        Some(StreamEvent::Data(body)) => break Some(body),
                        Some(StreamEvent::Credit(bytes)) => {
                            credit = credit.saturating_add(bytes);
                        }
                        Some(StreamEvent::Closed) | None => break None,
                    }
                }
            };
            let first = tokio::select! {
                biased;
                () = flow.closed() => {
                    sender.close().await;
                    return;
                }
                first = first => first,
            };
            let Some(first) = first else {
                return;
            };
            match session_msg::decode(&first) {
                // The Target runs a holder stop with its own Service. No
                // message of the Controller reaches the holder.
                Ok(SessionMsg::HolderStop { force, dry_run }) => {
                    let taken = u32::try_from(first.len()).unwrap_or(u32::MAX);
                    let _ = sender.grant_credit(taken).await;
                    service.answer_holder_stop(&sender, force, dry_run).await;
                }
                // The Target restarts its own holder from its own install
                // path. The path of the request is not read. A dry run runs
                // the checks alone.
                Ok(SessionMsg::HolderRestart {
                    dry_run: true,
                    force,
                    ..
                }) => {
                    let taken = u32::try_from(first.len()).unwrap_or(u32::MAX);
                    let _ = sender.grant_credit(taken).await;
                    if force {
                        send_error(&sender, "invalid_params").await;
                        sender.close().await;
                    } else {
                        service.answer_holder_restart_check(&sender).await;
                    }
                }
                Ok(SessionMsg::HolderRestart { force, .. }) => {
                    let taken = u32::try_from(first.len()).unwrap_or(u32::MAX);
                    let _ = sender.grant_credit(taken).await;
                    service.answer_holder_restart(&sender, force).await;
                }
                Ok(request) if request.is_request() => {
                    let taken = u32::try_from(first.len()).unwrap_or(u32::MAX);
                    let _ = sender.grant_credit(taken).await;
                    let controller = controller_of(&peer, &name);
                    // The relay reads the close of the flow itself. A
                    // streamed exec then carries the end of its child
                    // first. At its end the reader and the writer end, and
                    // the holder connection closes. The holder lets the
                    // client go, and the session stays.
                    service
                        .relay(
                            RelayScope::Terminal,
                            sender.clone(),
                            receiver,
                            request,
                            controller,
                            credit,
                            &flow,
                        )
                        .await;
                }
                // Every other first message is a protocol violation. The
                // start message of the earlier exec form is one of them:
                // it is no message of the session protocol.
                Ok(_) | Err(_) => sender.report_violation().await,
            }
        });
    }

    /// Relay one terminal stream to one holder connection.
    ///
    /// The Service sets the Controller of the request and sends it to the
    /// holder. It then copies each body both ways, unchanged. It decodes
    /// each body first: a Controller message that is unknown, malformed,
    /// or out of order closes the Session. The holder connection is read
    /// only while the stream holds the credit of a whole frame. The back
    /// pressure of this client therefore reaches the holder.
    ///
    /// A task of its own writes the bodies of the Controller to the
    /// holder. The relay thus reads the stream also while a write waits.
    /// The end of the stream then closes the holder connection at once,
    /// and the holder lets the client go.
    ///
    /// A write to the holder waits without a time bound. A pane that
    /// reads no keys holds the keys of a paste. The holder then reads
    /// nothing more of this client. The credit of the stream carries that
    /// back pressure to the Controller, and the attach stays.
    ///
    /// A close of the flow by a revoke ends the relay at once. A close
    /// before the admission of the request sends nothing to the holder.
    /// A flow in flight reads the answer of its start first. A streamed
    /// exec asks the holder for the end of its child. It relays the
    /// output and the end of the child, and then it closes. An
    /// asynchronous child whose start the close met stays, as every
    /// asynchronous child stays after a revoke. The relay sends its answer
    /// and closes, and the result stays readable by its handle. The end
    /// bound of a process bounds the wait for the last message. The relay
    /// takes no message of the Controller in that time. The end of the
    /// stream does not end the wait.
    ///
    /// A holder that ends before the flow ends gives `holder_lost`. The
    /// relay sees that end in two ways. The reader reads the end of the
    /// holder connection, or a write to the holder fails. A write that
    /// waits fails too when the holder connection ends. The relay thus
    /// sees the end also while the stream holds no credit for the reader.
    ///
    /// A `terminal` stream keeps to the sessions of the kind `terminal`
    /// (see [`RelayScope`]). The agent capability relays the attach of an
    /// Agent session with the scope [`RelayScope::Agent`].
    ///
    /// An attach rejoins the holder after its restart event, with no
    /// message to the Controller. The relay holds each later body of the
    /// Controller. The old writer sends the bodies before the event, and
    /// it then closes the write half of the holder connection. At the end
    /// of the old connection the relay connects again. It takes the slot of
    /// its client back (see [`TerminalService::rejoin_holder`]). It drops
    /// that second `attached` and then sends the held bodies. An attach
    /// that the holder refused with `restart_running` runs again the same
    /// way, as it came. The wait ends with `holder_lost` at
    /// [`REJOIN_BOUND`](lptr_cap_terminal::holder::pane::REJOIN_BOUND)
    /// after the event. Only the relay builds a rejoin: it drops the
    /// `rejoin` field of the first request of the Controller.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn relay(
        &self,
        scope: RelayScope,
        sender: StreamSender,
        mut receiver: StreamReceiver,
        mut request: SessionMsg,
        controller: ControllerInfo,
        early_credit: u32,
        entry: &FlowEntry,
    ) {
        if scope == RelayScope::Terminal {
            request.strip_start_form();
            // After a Service restart the mirror holds no row until its
            // first feed. A request that names a session thus waits for
            // the feed, so an Agent session never reads as unknown.
            if session_selector(&request).is_some() {
                self.mirror.ensure().await;
            }
            if self.names_agent_session(&request) {
                send_error(&sender, ERR_SESSION_NOT_FOUND).await;
                sender.close().await;
                return;
            }
        }
        // The log lines of an exec name the peer, never a word of the
        // command. The start line holds the byte length of the text alone.
        let peer = controller.short_id.clone();
        let command_bytes = match &request {
            SessionMsg::ExecStart { words, .. } => joined_len(words),
            _ => 0,
        };
        // The shell that a new session names, for its start line.
        let requested_shell = match &request {
            SessionMsg::SessionNew { shell, .. } => shell.clone(),
            _ => None,
        };
        // Only the relay builds a rejoin, after a restart event. A rejoin
        // in the first request could name the slot of another client, so
        // the relay drops it. The holder then gives a new client ID.
        if let SessionMsg::SessionAttach { rejoin, .. } = &mut request {
            *rejoin = None;
        }
        let control = matches!(&request, SessionMsg::SessionAttach { control: true, .. });
        // The size of the client terminal, for a rejoin. Each resize of
        // the Controller changes it.
        let mut size = match &request {
            SessionMsg::SessionAttach { cols, rows, .. } => cols.zip(*rows),
            SessionMsg::SessionNew {
                cols,
                rows,
                attach: true,
                ..
            } => Some((*cols, *rows)),
            _ => None,
        };
        request.set_controller(controller);
        let closing = entry.closed();
        tokio::pin!(closing);
        let connected = tokio::select! {
            biased;
            () = &mut closing => {
                sender.close().await;
                return;
            }
            connected = self.connect_holder(&request) => connected,
        };
        let connection = match connected {
            Ok(connection) => connection,
            Err(error) => {
                answer_without_holder(&sender, &request, &error).await;
                return;
            }
        };
        // A holder answers, so the mirror can follow it. The start of a
        // feed runs beside the flow: a stalled holder holds no request.
        // An exec start waits for the feed first, so the grant count
        // holds the child from its start. A failed feed holds no start:
        // the holder keeps the end of the child for a later feed.
        let mirror = Arc::clone(&self.mirror);
        if matches!(request, SessionMsg::ExecStart { .. }) {
            mirror.ensure().await;
        } else {
            tokio::spawn(async move {
                mirror.ensure().await;
            });
        }
        let mut flow = Flow::new(&request);
        #[cfg(test)]
        self.hold_at(HandoffPoint::BeforeAdmit, &request).await;
        // A close that came first sends nothing to the holder, so no
        // process of the peer starts.
        if !entry.admit(flow.starts()) {
            sender.close().await;
            return;
        }
        let (holder_read, mut holder_write) = connection.into_stream().into_split();
        // The session of an attach, from its `attached` message.
        let mut attached_session: Option<String> = None;
        // The rejoin after a restart event, while it waits.
        let mut rejoin: Option<Rejoin> = None;
        // The bodies of the Controller that wait for the new connection.
        let mut held: Option<mpsc::Receiver<Vec<u8>>> = None;
        // Whether the Controller asked to detach.
        let mut detach_asked = false;
        // Whether the relay holds that detach for the new connection: it
        // came after a restart event.
        let mut detach_held = false;
        // The scrollback fetches that the holder did not answer yet. The
        // restart event ends the old connection, so a fetch that the old
        // holder did not answer then gets `restart_running`.
        let mut fetches: Vec<u32> = Vec::new();
        let sent = tokio::time::timeout(
            REQUEST_WRITE_BOUND,
            lptr_cap_terminal::holder::socket::write_msg(&mut holder_write, &request),
        )
        .await;
        if !matches!(sent, Ok(Ok(()))) {
            send_error(&sender, ERR_HOLDER_LOST).await;
            sender.close().await;
            return;
        }
        #[cfg(test)]
        self.hold_at(HandoffPoint::AfterWrite, &request).await;

        let window = Arc::new(CreditWindow::new(INITIAL_STREAM_CREDIT));
        window.give(early_credit);
        let (holder_tx, mut holder_rx) = mpsc::channel(1);
        // The two halves of the holder connection drop with their tasks,
        // also in a write that waits. The holder then reads the close. The
        // guards end both tasks on every end of the relay, also at the
        // drop of its future.
        let mut _reader = AbortOnDrop(tokio::spawn(read_holder(
            holder_read,
            Arc::clone(&window),
            holder_tx,
        )));
        // The credit bounds the bodies that wait for the holder: each one
        // gives its credit back only after its write. A Controller that
        // keeps its credit thus never fills this channel. A write waits
        // without a time bound, so this bound alone holds the bodies of a
        // Controller over its credit.
        let (mut to_holder, bodies) = mpsc::channel(crate::STREAM_INBOUND_DEPTH);
        let mut writer = AbortOnDrop(tokio::spawn(write_holder(
            holder_write,
            bodies,
            sender.clone(),
        )));
        // The exec child of this flow, from its start on.
        let mut exec_child: Option<String> = None;
        // The end of the wait after a close of the flow. The answer of a
        // start and the last messages of a child come before it.
        let mut drain_until: Option<tokio::time::Instant> = None;
        // Whether the stream of the Controller can still give an event.
        let mut stream_open = true;
        // Whether the writer task ended while the relay waited for the
        // last messages of the holder.
        let mut writer_done = false;
        // The log lines of the attach of this flow. Its drop writes the
        // detach line, also at the end of the relay.
        let mut attach_log: Option<AttachLog> = None;
        // Whether the request starts a streamed child. The holder reads the
        // connection of such a child until its end.
        let streamed_exec = matches!(
            &request,
            SessionMsg::ExecStart {
                run_async: false,
                ..
            }
        );
        loop {
            let far = tokio::time::Instant::now() + crate::process::PROCESS_END_DEADLINE;
            tokio::select! {
                () = &mut closing, if drain_until.is_none() => {
                    if !flow.in_flight() {
                        sender.close().await;
                        break;
                    }
                    // The holder reads this ask after the start of a
                    // streamed child. The group rule thus ends a child
                    // that starts now. A full channel holds an ask of the
                    // Controller, and a closed one meets the writer end.
                    // The holder reads no message of an asynchronous
                    // start. Its child stays after the close.
                    if streamed_exec
                        && let Ok(body) = session_msg::encode(&SessionMsg::ExecStop {})
                    {
                        let _ = to_holder.try_send(body);
                    }
                    // The answer of the start and the end of the child
                    // come within this bound.
                    drain_until = Some(far);
                }
                () = tokio::time::sleep_until(drain_until.unwrap_or(far)), if drain_until.is_some() => {
                    sender.close().await;
                    break;
                }
                item = holder_rx.recv() => {
                    let Some((message, body)) = item else {
                        if let Some(waiting) = rejoin.take() {
                            // A detach that the old holder took ends the
                            // attach: no slot waits for it. A detach that
                            // the relay holds goes to the new connection,
                            // so the slot leaves at the rejoin.
                            if detach_asked && !detach_held {
                                if let Ok(body) = session_msg::encode(&SessionMsg::Detached {
                                    reason: lptr_cap_terminal::holder::REASON_DETACH.to_string(),
                                }) {
                                    let _ = sender.send(body).await;
                                }
                                sender.close().await;
                                break;
                            }
                            // The size of a slot that leaves at once does
                            // not count in the size rule.
                            let again = match waiting.client {
                                Some(client) => rejoin_request(
                                    &request,
                                    attached_session.as_deref().unwrap_or_default(),
                                    size.filter(|_| !detach_held),
                                    client,
                                ),
                                None => request.clone(),
                            };
                            let joined = tokio::select! {
                                biased;
                                () = &mut closing => None,
                                joined = self.rejoin_holder(&again, waiting.until) => Some(joined),
                            };
                            let (connection, attached) = match joined {
                                Some(Ok(joined)) => joined,
                                Some(Err(code)) => {
                                    send_error(&sender, &code).await;
                                    sender.close().await;
                                    break;
                                }
                                None => {
                                    sender.close().await;
                                    break;
                                }
                            };
                            let (holder_read, holder_write) = connection.into_stream().into_split();
                            let (holder_tx, rx) = mpsc::channel(1);
                            holder_rx = rx;
                            _reader = AbortOnDrop(tokio::spawn(read_holder(
                                holder_read,
                                Arc::clone(&window),
                                holder_tx,
                            )));
                            let Some(bodies) = held.take() else {
                                sender.close().await;
                                break;
                            };
                            writer = AbortOnDrop(tokio::spawn(write_holder(
                                holder_write,
                                bodies,
                                sender.clone(),
                            )));
                            writer_done = false;
                            // The new connection takes the held detach.
                            detach_held = false;
                            // A refused attach got no `attached` yet, so the
                            // Controller reads this one. A rejoin drops it.
                            if waiting.client.is_none() {
                                if let SessionMsg::Attached { session, .. } = &attached {
                                    attached_session = Some(session.clone());
                                    attach_log = Some(AttachLog::start(session, &peer, control));
                                }
                                flow.observe(&attached);
                                if let Ok(body) = session_msg::encode(&attached)
                                    && sender.send(body).await.is_err()
                                {
                                    break;
                                }
                            }
                            continue;
                        }
                        // The holder closed its connection, or it sent a
                        // body that did not decode.
                        if !flow.finished {
                            send_error(&sender, ERR_HOLDER_LOST).await;
                        }
                        sender.close().await;
                        break;
                    };
                    // The restart event, and the refusal of an attach during
                    // a restart, start a rejoin. The Controller reads
                    // neither.
                    let restart = match &message {
                        SessionMsg::HolderRestarting { client: Some(client) }
                            if flow.attaches() && attached_session.is_some() =>
                        {
                            Some(Some(*client))
                        }
                        SessionMsg::Error { code, .. }
                            if code == ERR_RESTART_RUNNING
                                && matches!(request, SessionMsg::SessionAttach { .. })
                                && attached_session.is_none() =>
                        {
                            Some(None)
                        }
                        _ => None,
                    };
                    if let Some(client) = restart {
                        // The Controller reads neither body, so its charge
                        // goes back to the window.
                        window.give_back(data_charge(body.len()));
                        // The old holder answers no fetch after its event.
                        for id in fetches.drain(..) {
                            if let Ok(body) = session_msg::encode(&SessionMsg::Error {
                                code: ERR_RESTART_RUNNING.to_string(),
                                id: Some(id),
                            }) && sender.send(body).await.is_err()
                            {
                                break;
                            }
                        }
                        rejoin = Some(Rejoin {
                            client,
                            until: tokio::time::Instant::now()
                                + lptr_cap_terminal::holder::pane::REJOIN_BOUND,
                        });
                        // The old writer sends the bodies that it has, and
                        // its end closes the write half of the connection.
                        let (later, waiting) = mpsc::channel(crate::STREAM_INBOUND_DEPTH);
                        drop(std::mem::replace(&mut to_holder, later));
                        held = Some(waiting);
                        writer_done = true;
                        continue;
                    }
                    flow.observe(&message);
                    if let SessionMsg::ScrollbackLines { id, .. }
                    | SessionMsg::Error { id: Some(id), .. } = &message
                    {
                        fetches.retain(|fetch| fetch != id);
                    }
                    // A list of a terminal stream names no Agent session.
                    let body = match scope {
                        RelayScope::Terminal => without_agent_rows(&message).unwrap_or(body),
                        RelayScope::Agent => body,
                    };
                    // The registry shows a start or an end before the
                    // Controller reads it.
                    match &message {
                        SessionMsg::SessionStarted { session, .. } => {
                            self.mirror.settle(session, true).await;
                            // Without a named shell the holder chose the
                            // login shell, and the mirror names it.
                            let shell = requested_shell.clone().or_else(|| {
                                self.processes.mirror_get(session).map(|entry| entry.command)
                            });
                            log_session_start(session, shell.as_deref());
                        }
                        SessionMsg::Attached { session, .. } => {
                            attached_session = Some(session.clone());
                            attach_log = Some(AttachLog::start(session, &peer, control));
                        }
                        SessionMsg::Pause { .. } => {
                            if let Some(attach) = &attach_log {
                                attach.pause();
                            }
                        }
                        SessionMsg::Detached { .. } => {
                            drop(attach_log.take());
                        }
                        SessionMsg::SessionStopped { session, .. }
                        | SessionMsg::SessionExit { session, .. } => {
                            self.mirror.settle(session, false).await;
                        }
                        // The relay writes the start line of a child. The
                        // feed writes its end line.
                        SessionMsg::ExecStarted { id, .. } => {
                            log_exec_start(&peer, id, command_bytes);
                            exec_child = Some(id.clone());
                        }
                        // The holder puts the end of the child in its feed
                        // before the exit. The feed writes the end line
                        // before it drops the row. This wait thus puts the
                        // line before the exit, while the feed runs.
                        SessionMsg::ExecExit { .. } => {
                            if let Some(child) = &exec_child {
                                self.mirror.settle(child, false).await;
                            }
                        }
                        // An asynchronous child stays also when a close met
                        // its start: its answer goes on, and the flow ends.
                        SessionMsg::ExecQueued { id, .. } => {
                            log_exec_start(&peer, id, command_bytes);
                        }
                        _ => {}
                    }
                    // The flow stays in flight until its last body went out
                    // and its stream closed. A close in that time thus waits
                    // for the exit of a streamed child (see below).
                    #[cfg(test)]
                    if matches!(message, SessionMsg::ExecExit { .. }) {
                        self.hold_at(HandoffPoint::ExitSend, &request).await;
                    }
                    // A Controller that reads nothing holds this send. A
                    // close of the flow still reaches the holder here. Thus
                    // the end of a streamed child waits for no stream.
                    let send = sender.send(body);
                    tokio::pin!(send);
                    let sent = loop {
                        tokio::select! {
                            sent = &mut send => break sent.is_ok(),
                            () = &mut closing, if drain_until.is_none() => {
                                if streamed_exec
                                    && let Ok(stop) = session_msg::encode(&SessionMsg::ExecStop {})
                                {
                                    let _ = to_holder.try_send(stop);
                                }
                                drain_until = Some(far);
                            }
                            () = tokio::time::sleep_until(drain_until.unwrap_or(far)), if drain_until.is_some() => {
                                break false;
                            }
                        }
                    };
                    if !sent {
                        break;
                    }
                    // A closed flow ends when nothing of it is in flight.
                    // The close returns when its frame is on the wire. The
                    // drop of the entry at the end of the flow then ends the
                    // wait of a revoke.
                    if flow.finished || (drain_until.is_some() && !flow.in_flight()) {
                        sender.close().await;
                        break;
                    }
                    // The flow goes on, so its last body is still to come.
                    entry.set_in_flight(flow.in_flight());
                }
                // A write to the holder failed: the holder connection
                // ended. After a close the relay still reads the messages
                // that the holder sent before its end. The end of the
                // reader or the bound of the wait then ends the relay.
                _ = &mut writer.0, if !writer_done => {
                    if drain_until.is_some() {
                        writer_done = true;
                        continue;
                    }
                    send_error(&sender, ERR_HOLDER_LOST).await;
                    sender.close().await;
                    break;
                }
                event = receiver.recv(), if stream_open => match event {
                    // After a close, no message of the Controller reaches
                    // the holder.
                    Some(StreamEvent::Data(_)) if drain_until.is_some() => {}
                    // A flow in flight waits for its answer also after the
                    // end of the stream.
                    Some(StreamEvent::Closed) | None if drain_until.is_some() => {
                        stream_open = false;
                    }
                    Some(StreamEvent::Data(body)) => {
                        let decoded = session_msg::decode(&body);
                        let admitted = matches!(&decoded, Ok(message) if flow.admits(message));
                        if !admitted {
                            sender.report_violation().await;
                            break;
                        }
                        match decoded {
                            Ok(SessionMsg::Resize { cols, rows }) => size = Some((cols, rows)),
                            Ok(SessionMsg::Detach {}) => {
                                detach_asked = true;
                                detach_held |= rejoin.is_some();
                            }
                            Ok(SessionMsg::Scrollback { id, .. }) => fetches.push(id),
                            _ => {}
                        }
                        match to_holder.try_send(body) {
                            Ok(()) => {}
                            // More bodies than the credit allows.
                            Err(TrySendError::Full(_)) => {
                                sender.report_violation().await;
                                break;
                            }
                            Err(TrySendError::Closed(_)) => {
                                send_error(&sender, ERR_HOLDER_LOST).await;
                                sender.close().await;
                                break;
                            }
                        }
                    }
                    Some(StreamEvent::Credit(bytes)) => window.give(bytes),
                    Some(StreamEvent::Closed) | None => break,
                },
            }
        }
    }

    /// Connect to the holder again for a rejoin, and send its attach.
    ///
    /// The connect waits while the holder runs its restart: the listening
    /// socket keeps the connection until an image accepts it. A holder that
    /// ended frees its lock, and the answer is `holder_lost` at once. A
    /// failed connect, a connection that ends, and `restart_running` try
    /// again after [`REJOIN_STEP`]. Another error of the holder is the
    /// answer, such as `session_not_found`. The answer holds the new
    /// connection and its `attached` message. At `until` the answer is
    /// `holder_lost`.
    async fn rejoin_holder(
        &self,
        request: &SessionMsg,
        until: tokio::time::Instant,
    ) -> Result<(HolderConnection, SessionMsg), String> {
        loop {
            let attempt = tokio::time::timeout_at(until, async {
                let mut connection = match connect(&self.data_dir).await {
                    Ok(connection) => connection,
                    Err(HolderError::NotRunning { .. }) => {
                        return Err(Some(ERR_HOLDER_LOST.to_string()));
                    }
                    Err(_) => return Err(None),
                };
                if connection.send(request).await.is_err() {
                    return Err(None);
                }
                match connection.recv().await {
                    Ok(attached @ SessionMsg::Attached { .. }) => Ok((connection, attached)),
                    Ok(SessionMsg::Error { code, .. }) if code != ERR_RESTART_RUNNING => {
                        Err(Some(code))
                    }
                    Ok(_) | Err(_) => Err(None),
                }
            })
            .await;
            match attempt {
                Ok(Ok(joined)) => return Ok(joined),
                Ok(Err(Some(code))) => return Err(code),
                Ok(Err(None)) => {}
                Err(_) => return Err(ERR_HOLDER_LOST.to_string()),
            }
            if tokio::time::Instant::now() + REJOIN_STEP >= until {
                return Err(ERR_HOLDER_LOST.to_string());
            }
            tokio::time::sleep(REJOIN_STEP).await;
        }
    }

    /// Report whether the selector of a request names an Agent session.
    ///
    /// The mirror of the holder knows the kind of each session. The check
    /// reads the mirror as it stands and opens no holder connection. The
    /// relay brings the mirror up to date first. A request without a
    /// selector names none, and neither does a selector of no known
    /// session. The holder then answers as before.
    fn names_agent_session(&self, request: &SessionMsg) -> bool {
        let Some(selector) = session_selector(request) else {
            return false;
        };
        self.processes
            .session_by_selector(selector)
            .is_some_and(|entry| entry.kind == crate::process::registry::ProcessKind::Agent)
    }

    /// The mirror of the holder in the process registry.
    pub(crate) fn mirror(&self) -> &Arc<HolderMirror> {
        &self.mirror
    }

    /// Bring the mirror up to date, and report whether it shows the
    /// holder as it is.
    ///
    /// The answer is true when a feed runs, and when the last feed found
    /// no holder. A holder of another protocol range, and a feed that
    /// failed, give false: the mirror then keeps its last rows.
    pub(crate) async fn mirror_is_current(&self) -> bool {
        if self.mirror.ensure().await {
            return true;
        }
        self.processes.holder_known() == Some(HolderState::Absent)
    }

    /// Connect to the session holder for one request.
    ///
    /// A request that creates a session starts the holder when none
    /// answers. Every other request only connects, after the test of the
    /// holder lock, so it never starts a holder.
    ///
    /// Under the socket unit, the Service never starts a holder itself. A
    /// request that creates a session connects with no lock test, and
    /// systemd starts the holder. A missing socket then gives
    /// [`HolderError::UnitSocketMissing`], and the relay answers
    /// `holder_unavailable` with a warn line that names the socket unit.
    pub(crate) async fn connect_holder(
        &self,
        request: &SessionMsg,
    ) -> Result<HolderConnection, HolderError> {
        if !starts_holder(request) {
            return connect(&self.data_dir).await;
        }
        if self.activation == HolderActivation::Socket {
            return match connect_socket(&self.data_dir).await {
                Err(HolderError::NotRunning { path }) => {
                    Err(HolderError::UnitSocketMissing { path })
                }
                other => other,
            };
        }
        let Some(exe) = self.holder_exe() else {
            return Err(HolderError::NotRunning {
                path: lptr_cap_terminal::holder::socket::socket_path(&self.data_dir),
            });
        };
        connect_or_start(&self.data_dir, &exe).await
    }

    /// Stop the session holder of this Point and every session.
    ///
    /// The call starts no holder: the lock test of [`connect`] comes
    /// first. No holder gives `running: false`. A holder of protocol
    /// version 4 lists and decides in one step (see
    /// [`HolderConnection::stop`]). A holder of the range `1..=3` gives its
    /// list, and this Service decides by the same rule. A dry run stops
    /// nothing, and `force` or no session stops. Such a holder ends by
    /// SIGTERM to the peer of its socket. The signal goes only to a
    /// process ID greater than 1, and only when the socket unit file is
    /// absent.
    ///
    /// After a stop the call waits up to [`HOLDER_STOP_BOUND`] for the free
    /// lock. A lock that stays held gives [`ERR_HOLDER_LOCK`]. Every other
    /// failure gives the code of the session protocol.
    pub(crate) async fn stop_holder(
        &self,
        force: bool,
        dry_run: bool,
    ) -> Result<lptr_ipc::HolderStopResult, String> {
        use lptr_cap_terminal::client::StopError;
        use lptr_cap_terminal::holder::{activation, socket};
        let Ok(_restart) = self.restart_lock.try_lock() else {
            return Err(session_msg::ERR_RESTART_RUNNING.to_string());
        };
        let mut connection = match connect(&self.data_dir).await {
            Ok(connection) => connection,
            Err(HolderError::NotRunning { .. }) => {
                return Ok(lptr_ipc::HolderStopResult::default());
            }
            Err(HolderError::Version { .. }) => return Err(ERR_HOLDER_VERSION.to_string()),
            Err(error) => {
                lptr_log::emit!(lptr_log::catalog::HOLDER_UNAVAILABLE, error = error);
                return Err(ERR_HOLDER_UNAVAILABLE.to_string());
            }
        };
        let answer = async {
            if connection.version() >= socket::RESTART_VERSION {
                let answer = connection.stop(force, dry_run).await?;
                return Ok((answer.sessions, answer.stopped));
            }
            let sessions = connection.list().await?;
            let stop = !dry_run && (force || sessions.is_empty());
            if stop
                && !activation::socket_unit_file_exists()
                && let Some(pid) = activation::signal_target(connection.holder_pid())
            {
                // SAFETY: `kill` only sends a signal and touches no memory.
                // The pid is the peer of the holder socket. The peer check
                // of the connection found the user of this process.
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
            }
            Ok((sessions, stop))
        };
        let (sessions, stopped) = match tokio::time::timeout(HOLDER_STOP_ANSWER_BOUND, answer).await
        {
            Ok(Ok(answer)) => answer,
            Ok(Err(StopError::Holder(code))) => return Err(code),
            Ok(Err(StopError::Connection(error))) => {
                tracing::debug!("the holder stop failed: {error}");
                return Err(ERR_HOLDER_LOST.to_string());
            }
            Err(_) => return Err(ERR_HOLDER_LOST.to_string()),
        };
        drop(connection);
        if stopped {
            let deadline = tokio::time::Instant::now() + HOLDER_STOP_BOUND;
            while socket::lock_held(&self.data_dir).unwrap_or(true) {
                if tokio::time::Instant::now() >= deadline {
                    return Err(ERR_HOLDER_LOCK.to_string());
                }
                tokio::time::sleep(HOLDER_STOP_PAUSE).await;
            }
        }
        Ok(lptr_ipc::HolderStopResult {
            running: true,
            stopped,
            sessions: sessions
                .iter()
                .map(|session| lptr_ipc::HolderSessionRef {
                    id: session.id.clone(),
                    name: session.name.clone(),
                    kind: session.kind.clone(),
                })
                .collect(),
        })
    }

    /// Run the checks of a restart of the holder of this Point, and change
    /// nothing.
    ///
    /// The call takes no restart lock. A held lock gives
    /// `restart_running`. No holder gives `running: false`. A holder of
    /// version 4 runs the binary check and the state check. A holder of
    /// the range `1..=3` fails with `restart_unsupported`, and its list
    /// comes from `session_list`. The result names the two builds and the
    /// sessions that `--force` would end.
    pub(crate) async fn check_holder_restart(
        &self,
    ) -> Result<lptr_ipc::HolderRestartResult, String> {
        use lptr_cap_terminal::client::StopError;
        use lptr_cap_terminal::holder::socket;
        if self.restart_lock.try_lock().is_err() {
            return Err(session_msg::ERR_RESTART_RUNNING.to_string());
        }
        let mut connection = match connect(&self.data_dir).await {
            Ok(connection) => connection,
            Err(HolderError::NotRunning { .. }) => {
                return Ok(lptr_ipc::HolderRestartResult::default());
            }
            Err(HolderError::Version { .. }) => return Err(ERR_HOLDER_VERSION.to_string()),
            Err(_) => return Err(ERR_HOLDER_UNAVAILABLE.to_string()),
        };
        let before = connection.holder_build().to_string();
        let exe = self.holder_exe().unwrap_or_default();
        let answer = if connection.version() >= socket::RESTART_VERSION {
            connection.restart_check(&exe.display().to_string()).await
        } else {
            connection.list().await.map(|sessions| {
                (
                    Some(session_msg::ERR_RESTART_UNSUPPORTED.to_string()),
                    sessions,
                )
            })
        };
        let (code, sessions) = match answer {
            Ok(answer) => answer,
            Err(StopError::Holder(code)) => return Err(code),
            Err(StopError::Connection(_)) => return Err(ERR_HOLDER_LOST.to_string()),
        };
        Ok(lptr_ipc::HolderRestartResult {
            running: true,
            before: Some(before),
            after: Some(lptr_cap_terminal::holder::socket::BUILD.to_string()),
            sessions: Some(u32::try_from(sessions.len()).unwrap_or(u32::MAX)),
            check: Some(lptr_ipc::HolderRestartCheck {
                passed: code.is_none(),
                code,
                sessions: sessions
                    .iter()
                    .map(|session| lptr_ipc::HolderSessionRef {
                        id: session.id.clone(),
                        name: session.name.clone(),
                        kind: session.kind.clone(),
                    })
                    .collect(),
            }),
            ..Default::default()
        })
    }

    /// Move the session holder of this Point to the install path in place.
    ///
    /// The call holds the restart lock from the request to the answer. A
    /// held lock gives `restart_running` at once. The call starts no
    /// holder before the request: no holder gives `running: false`. With
    /// `only_other_build`, a holder of the build of this Service stays.
    ///
    /// A holder of version 4 runs the restart and answers. The new image
    /// answers `holder_restarted`, within [`HOLDER_RESTART_BOUND`]. A
    /// failed check gives its code. With `force`, a failed check stops the
    /// old holder, and its sessions end. The call then waits for the free
    /// lock and starts a new holder from the install path. A holder of the
    /// range `1..=3` gives `restart_unsupported`, or with `force` the
    /// SIGTERM of the stop path.
    ///
    /// The Service writes one line of each restart into its own log, from
    /// the answer. A restart gives the `info` line with the builds, the
    /// session count, and the time. A failure gives the `warn` line with
    /// the code. The holder writes its own lines too. Only the socket unit
    /// gives them a log. A lazy start sends the stderr of the holder to the
    /// null device.
    pub(crate) async fn restart_holder(
        &self,
        force: bool,
        only_other_build: bool,
    ) -> Result<lptr_ipc::HolderRestartResult, String> {
        let answer = self.run_holder_restart(force, only_other_build).await;
        match &answer {
            Ok(result) if result.restarted => lptr_log::emit!(
                lptr_log::catalog::HOLDER_RESTARTED,
                before = result.before.as_deref().unwrap_or_default(),
                after = result.after.as_deref().unwrap_or_default(),
                sessions = result.sessions.unwrap_or(0),
                millis = result.millis.unwrap_or(0)
            ),
            Ok(_) => {}
            Err(code) => {
                lptr_log::emit!(lptr_log::catalog::HOLDER_RESTART_ANSWER_FAILED, code = code)
            }
        }
        answer
    }

    /// Run one restart of [`TerminalService::restart_holder`], with no log
    /// line.
    async fn run_holder_restart(
        &self,
        force: bool,
        only_other_build: bool,
    ) -> Result<lptr_ipc::HolderRestartResult, String> {
        use lptr_cap_terminal::holder::{activation, socket};
        let Ok(_restart) = self.restart_lock.try_lock() else {
            return Err(session_msg::ERR_RESTART_RUNNING.to_string());
        };
        let mut connection = match connect(&self.data_dir).await {
            Ok(connection) => connection,
            Err(HolderError::NotRunning { .. }) => {
                return Ok(lptr_ipc::HolderRestartResult::default());
            }
            Err(HolderError::Version { .. }) => return Err(ERR_HOLDER_VERSION.to_string()),
            // The error can hold the path of the data directory. The caller
            // writes the one line of the failed restart, with the code alone.
            Err(_) => return Err(ERR_HOLDER_UNAVAILABLE.to_string()),
        };
        let before = connection.holder_build().to_string();
        let own_build = lptr_cap_terminal::holder::socket::BUILD;
        if only_other_build && before == own_build {
            return Ok(lptr_ipc::HolderRestartResult {
                running: true,
                before: Some(before.clone()),
                after: Some(before),
                ..Default::default()
            });
        }
        let Some(exe) = self.holder_exe() else {
            return Err(session_msg::ERR_RESTART_FAILED.to_string());
        };
        // The count of the sessions that a forced restart ends.
        let count = match connect(&self.data_dir).await {
            Ok(mut lister) => lister.list().await.map(|list| list.len()).unwrap_or(0),
            Err(_) => 0,
        };
        let count = u32::try_from(count).unwrap_or(u32::MAX);
        if connection.version() < socket::RESTART_VERSION {
            if !force {
                return Err(session_msg::ERR_RESTART_UNSUPPORTED.to_string());
            }
            if !activation::socket_unit_file_exists()
                && let Some(pid) = activation::signal_target(connection.holder_pid())
            {
                // SAFETY: `kill` only sends a signal and touches no memory.
                // The pid is the peer of the holder socket of this user.
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
            }
            drop(connection);
            return self.start_after_forced_stop(before, count).await;
        }
        let request = SessionMsg::HolderRestart {
            exe: exe.display().to_string(),
            force,
            dry_run: false,
        };
        if connection.send(&request).await.is_err() {
            return Err(ERR_HOLDER_LOST.to_string());
        }
        match tokio::time::timeout(HOLDER_RESTART_BOUND, connection.recv()).await {
            Ok(Ok(SessionMsg::HolderRestarted {
                before,
                after,
                sessions,
                millis,
                ..
            })) => Ok(lptr_ipc::HolderRestartResult {
                running: true,
                restarted: true,
                before: Some(before),
                after: Some(after),
                sessions: Some(sessions),
                millis: Some(millis),
                ..Default::default()
            }),
            Ok(Ok(SessionMsg::HolderStopped { stopped: true, .. })) => {
                drop(connection);
                self.start_after_forced_stop(before, count).await
            }
            Ok(Ok(SessionMsg::Error { code, .. })) => Err(code),
            _ => Err(ERR_HOLDER_LOST.to_string()),
        }
    }

    /// Wait for the free holder lock after a forced restart, then start a
    /// new holder from the install path.
    ///
    /// Under the socket unit the connect starts it. Elsewhere the lazy
    /// start runs. The answer names the build of the new holder and the
    /// count of the sessions that ended.
    async fn start_after_forced_stop(
        &self,
        before: String,
        ended: u32,
    ) -> Result<lptr_ipc::HolderRestartResult, String> {
        use lptr_cap_terminal::holder::socket;
        let deadline = tokio::time::Instant::now() + HOLDER_STOP_BOUND;
        while socket::lock_held(&self.data_dir).unwrap_or(true) {
            if tokio::time::Instant::now() >= deadline {
                return Err(ERR_HOLDER_LOCK.to_string());
            }
            tokio::time::sleep(HOLDER_STOP_PAUSE).await;
        }
        let started = match self.holder_exe() {
            Some(exe) if self.activation != HolderActivation::Socket => {
                connect_or_start(&self.data_dir, &exe).await
            }
            _ => connect_socket(&self.data_dir).await,
        };
        let after = started
            .ok()
            .map(|connection| connection.holder_build().to_string());
        Ok(lptr_ipc::HolderRestartResult {
            running: true,
            forced: true,
            before: Some(before),
            after,
            sessions: Some(ended),
            ..Default::default()
        })
    }

    /// Answer the `holder_restart` request of a `terminal` stream, and
    /// close.
    ///
    /// The Target runs the restart with its own holder and its own install
    /// path (see [`TerminalService::restart_holder`]). The answer is one
    /// `holder_restarted` in the stream form, or one `error`.
    async fn answer_holder_restart(&self, sender: &StreamSender, force: bool) {
        let answer = match self.restart_holder(force, false).await {
            Ok(result) => SessionMsg::HolderRestarted {
                before: result.before.unwrap_or_default(),
                after: result.after.unwrap_or_default(),
                sessions: result.sessions.unwrap_or(0),
                millis: result.millis.unwrap_or(0),
                running: Some(result.running),
                forced: Some(result.forced),
            },
            Err(code) => error_msg(&code),
        };
        if let Ok(body) = session_msg::encode(&answer) {
            let _ = sender.send(body).await;
        }
        sender.close().await;
    }

    /// Answer the `holder_restart` request of a dry run on a `terminal`
    /// stream, and close.
    ///
    /// The Target runs the checks with its own holder and its own install
    /// path (see [`TerminalService::check_holder_restart`]). The answer is
    /// `holder_restart_checked` with its `holder_restart_checked_more`
    /// parts, or one `error`.
    async fn answer_holder_restart_check(&self, sender: &StreamSender) {
        let answer = match self.check_holder_restart().await {
            Ok(result) => {
                let check = result.check.unwrap_or(lptr_ipc::HolderRestartCheck {
                    passed: true,
                    code: None,
                    sessions: Vec::new(),
                });
                session_msg::split_holder_restart_checked(
                    result.running,
                    check.passed,
                    check.code,
                    result.before,
                    result.after,
                    check
                        .sessions
                        .into_iter()
                        .map(|session| session_msg::SessionRef {
                            id: session.id,
                            name: session.name,
                            kind: session.kind,
                        })
                        .collect(),
                )
                .unwrap_or_else(|_| vec![error_msg(ERR_HOLDER_LOST)])
            }
            Err(code) => vec![error_msg(&code)],
        };
        for message in answer {
            let Ok(body) = session_msg::encode(&message) else {
                break;
            };
            if sender.send(body).await.is_err() {
                break;
            }
        }
        sender.close().await;
    }

    /// Answer the `holder_stop` request of a `terminal` stream, and close.
    ///
    /// The Target runs the stop with its own holder (see
    /// [`TerminalService::stop_holder`]). The answer is `holder_stopped`
    /// with its `holder_stopped_more` parts, or one `error`.
    async fn answer_holder_stop(&self, sender: &StreamSender, force: bool, dry_run: bool) {
        let answer = match self.stop_holder(force, dry_run).await {
            Ok(result) => session_msg::split_holder_stopped(
                result.running,
                result.stopped,
                result
                    .sessions
                    .into_iter()
                    .map(|session| session_msg::SessionRef {
                        id: session.id,
                        name: session.name,
                        kind: session.kind,
                    })
                    .collect(),
            )
            .unwrap_or_else(|_| vec![error_msg(ERR_HOLDER_LOST)]),
            Err(code) => vec![error_msg(&code)],
        };
        for message in answer {
            let Ok(body) = session_msg::encode(&message) else {
                break;
            };
            if sender.send(body).await.is_err() {
                break;
            }
        }
        sender.close().await;
    }
}

/// The session selector of a request that names one session.
///
/// Such a request is an attach, a show, a stop, or an exec in a session.
fn session_selector(request: &SessionMsg) -> Option<&str> {
    match request {
        SessionMsg::SessionAttach { session, .. }
        | SessionMsg::SessionShow { session, .. }
        | SessionMsg::SessionStop { session, .. } => Some(session),
        SessionMsg::ExecStart {
            session: Some(session),
            ..
        } => Some(session),
        _ => None,
    }
}

/// Read the holder connection while the stream holds credit.
///
/// The reader takes the credit of the largest frame before each read. It
/// gives back the part that the body does not cost. A stream without
/// credit therefore stops the reads, and the holder meets the back
/// pressure of this client alone.
async fn read_holder(
    mut reader: tokio::net::unix::OwnedReadHalf,
    window: Arc<CreditWindow>,
    bodies: mpsc::Sender<(SessionMsg, Vec<u8>)>,
) {
    let frame_charge = data_charge(MAX_BODY_BYTES);
    loop {
        let taken = window.take(frame_charge, frame_charge).await;
        let Ok(body) = lptr_ipc::read_frame(&mut reader).await else {
            // A rejoin reads on with the same window, so the credit of the
            // read that found the end goes back.
            window.give_back(taken);
            return;
        };
        window.give_back(taken.saturating_sub(data_charge(body.len())));
        let Ok(message) = session_msg::decode(&body) else {
            return;
        };
        if bodies.send((message, body)).await.is_err() {
            return;
        }
    }
}

/// Write the admitted bodies of the Controller to the holder, in order.
///
/// A write has no time bound. The holder reads no message of a client
/// while its keys wait for room in the pane. A write can thus wait as
/// long as the shell reads no keys. The body keeps its credit in that
/// time, so the Controller meets the back pressure.
///
/// After a write the body left this Service. The Controller may then
/// send that much again, so the task gives the credit back. The task
/// ends at a failed write, and when the relay drops the channel. A write
/// that waits fails when the holder connection ends. The kernel then
/// ends it with a broken pipe or a reset. Its end drops the write half
/// of the holder connection.
async fn write_holder(
    mut writer: tokio::net::unix::OwnedWriteHalf,
    mut bodies: mpsc::Receiver<Vec<u8>>,
    sender: StreamSender,
) {
    while let Some(body) = bodies.recv().await {
        let taken = u32::try_from(body.len()).unwrap_or(u32::MAX);
        if !write_body(&mut writer, &body).await {
            return;
        }
        let _ = sender.grant_credit(taken).await;
    }
}

/// Write one body to the holder as one frame.
async fn write_body(writer: &mut tokio::net::unix::OwnedWriteHalf, body: &[u8]) -> bool {
    use tokio::io::AsyncWriteExt;
    lptr_ipc::write_frame(writer, body).await.is_ok() && writer.flush().await.is_ok()
}

/// The rejoin of one attach after a restart event of the holder.
#[derive(Debug, Clone, Copy)]
struct Rejoin {
    /// The client ID of the event. Nothing for an attach that the holder
    /// refused during a restart: that attach runs again as it came.
    client: Option<u32>,
    /// The end of the wait for the new connection.
    until: tokio::time::Instant,
}

/// The attach of a rejoin.
///
/// It names the session by its ID and holds the last size of the client.
/// It keeps the control flag and the Controller of the first request.
fn rejoin_request(
    request: &SessionMsg,
    session: &str,
    size: Option<(u16, u16)>,
    client: u32,
) -> SessionMsg {
    let (control, controller) = match request {
        SessionMsg::SessionAttach {
            control,
            controller,
            ..
        } => (*control, controller.clone()),
        SessionMsg::SessionNew { controller, .. } => (false, controller.clone()),
        _ => (false, None),
    };
    SessionMsg::SessionAttach {
        session: id_selector(session),
        cols: size.map(|size| size.0),
        rows: size.map(|size| size.1),
        control,
        controller,
        rejoin: Some(client),
    }
}

/// The sessions that one relay serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayScope {
    /// A `terminal` stream. The start form of a request goes away. A
    /// selector of an Agent session gives `session_not_found`. A list
    /// answer names no Agent session.
    Terminal,
    /// The attach of an Agent session for the agent capability. The
    /// relay copies every body unchanged.
    Agent,
}

/// The body of a list answer without its Agent sessions.
///
/// The answer is nothing when the message is no list part. It is
/// nothing when no row of it is an Agent session. The relay then keeps
/// the body as it is.
/// A part keeps its `more` flag, so the order of the parts stays.
fn without_agent_rows(message: &SessionMsg) -> Option<Vec<u8>> {
    let filtered = match message {
        SessionMsg::Sessions {
            holder,
            list,
            children,
            more,
        } if list.iter().any(|summary| summary.is_agent()) => SessionMsg::Sessions {
            holder: *holder,
            list: list
                .iter()
                .filter(|summary| !summary.is_agent())
                .cloned()
                .collect(),
            children: children.clone(),
            more: *more,
        },
        SessionMsg::SessionsMore {
            list,
            children,
            more,
        } if list.iter().any(|summary| summary.is_agent()) => SessionMsg::SessionsMore {
            list: list
                .iter()
                .filter(|summary| !summary.is_agent())
                .cloned()
                .collect(),
            children: children.clone(),
            more: *more,
        },
        _ => return None,
    };
    session_msg::encode(&filtered).ok()
}

/// Report whether a request starts the holder when none answers.
fn starts_holder(request: &SessionMsg) -> bool {
    matches!(
        request,
        SessionMsg::SessionNew { .. } | SessionMsg::ExecStart { session: None, .. }
    )
}

/// Answer a request that no holder serves.
///
/// Without a holder, a list shows no session, and a result read names no
/// result. Every other request that starts no holder names no session. A holder of another protocol
/// range makes the list show `needs_restart`, and every other request
/// gets `holder_version`. Every other fault gives `holder_unavailable`:
/// the start failed, or the holder did not answer. One warn line then
/// names the cause. It holds no field of the request.
async fn answer_without_holder(sender: &StreamSender, request: &SessionMsg, error: &HolderError) {
    let state = match error {
        HolderError::NotRunning { .. } if !starts_holder(request) => Some(HolderState::Absent),
        HolderError::Version { .. } => Some(HolderState::NeedsRestart),
        _ => None,
    };
    let answer = match (request, state) {
        (SessionMsg::SessionList { .. }, Some(holder)) => SessionMsg::Sessions {
            holder,
            list: Vec::new(),
            children: Vec::new(),
            more: false,
        },
        (_, Some(HolderState::NeedsRestart)) => error_msg(ERR_HOLDER_VERSION),
        // Without a holder no child and no result exist.
        (SessionMsg::ExecResult { .. }, Some(_)) => error_msg(ERR_RESULT_NOT_FOUND),
        (_, Some(_)) => error_msg(ERR_SESSION_NOT_FOUND),
        (_, None) => {
            lptr_log::emit!(lptr_log::catalog::HOLDER_UNAVAILABLE, error = error);
            error_msg(ERR_HOLDER_UNAVAILABLE)
        }
    };
    if let Ok(body) = session_msg::encode(&answer) {
        let _ = sender.send(body).await;
    }
    sender.close().await;
}

/// The byte length of the joined text of one `exec_start`.
///
/// The holder joins the words with one space, so the length counts one
/// space between two words. The start line of a child holds this length.
/// It never holds a word of the command: a first word such as
/// `TOKEN=value` can carry a secret.
fn joined_len(words: &[String]) -> usize {
    words
        .iter()
        .map(String::len)
        .sum::<usize>()
        .saturating_add(words.len().saturating_sub(1))
}

/// Write the log line of the start of one exec child.
///
/// The line holds the short ID of the peer and the process ID of the
/// child. It also holds the byte length of the command. It never holds a
/// word of the command, and never one byte of the output.
fn log_exec_start(peer: &str, id: &str, bytes: usize) {
    tracing::debug!(peer = %peer, process = %id, bytes, "exec start");
}

/// Write the log line of the end of one exec child.
///
/// The line holds the short ID of the peer and the process ID of the
/// child. It also holds the exit status alone: a code or a signal. The
/// holder feed alone writes the line (see [`crate::process::mirror`]). The
/// holder keeps the end of each child until the feed confirms the line.
/// The line thus also comes when the stream of a child closed before its
/// exit. It comes after a break of the feed and after a restart of the
/// Service too.
pub(crate) fn log_exec_end(peer: &str, id: &str, end: ChildEnd) {
    let status = match end {
        ChildEnd::Signal(signal) => format!("signal {signal}"),
        ChildEnd::Code(code) => format!("code {code}"),
    };
    tracing::debug!(peer = %peer, process = %id, status = %status, "exec end");
}

/// The longest file name of a shell that a log line holds.
const SHELL_LOG_LIMIT: usize = 32;

/// The file name of a shell path, in the visible form of a log line.
///
/// The line holds the file name alone, never the directory of the path.
/// An unknown shell gives an empty name.
fn shell_name(shell: Option<&str>) -> String {
    let name = shell
        .and_then(|path| std::path::Path::new(path).file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    lptr_trust::sanitize::visible_for_log(&name, SHELL_LOG_LIMIT)
}

/// Write the log line of the start of one terminal session.
///
/// The line holds the session ID and the file name of its shell. It
/// never holds a key, an output byte, or a snapshot.
fn log_session_start(session: &str, shell: Option<&str>) {
    tracing::debug!(session = %session, shell = %shell_name(shell), "terminal session start");
}

/// Write the log line of the end of one terminal session.
///
/// The mirror feed writes it when a session of the terminal kind leaves
/// the mirror. The line holds the same fields as the start line.
pub(crate) fn log_session_end(session: &str, shell: Option<&str>) {
    tracing::debug!(session = %session, shell = %shell_name(shell), "terminal session end");
}

/// The log lines of one attach of a Controller to a terminal session.
///
/// The value writes the attach line when the relay reads `attached`, and
/// the detach line at its drop. The relay drops it at `detached` and at
/// its own end. Thus each attach gets one detach line on every path. Each
/// line holds the session ID, the short ID of the Controller, and the
/// client kind.
#[derive(Debug)]
struct AttachLog {
    /// The session ID.
    session: String,
    /// The short ID of the Controller.
    peer: String,
    /// The client kind: `interactive` or `control`.
    kind: &'static str,
}

impl AttachLog {
    /// Write the attach line, and keep the fields for the later lines.
    fn start(session: &str, peer: &str, control: bool) -> Self {
        let kind = if control { "control" } else { "interactive" };
        tracing::debug!(session = %session, peer = %peer, kind = %kind, "terminal attach");
        Self {
            session: session.to_string(),
            peer: peer.to_string(),
            kind,
        }
    }

    /// Write the line of one pause of this client.
    fn pause(&self) {
        tracing::debug!(
            session = %self.session,
            peer = %self.peer,
            kind = %self.kind,
            "terminal pause"
        );
    }
}

impl Drop for AttachLog {
    fn drop(&mut self) {
        tracing::debug!(
            session = %self.session,
            peer = %self.peer,
            kind = %self.kind,
            "terminal detach"
        );
    }
}

/// Map the shell end of a stop answer to the end form of a reply.
///
/// The three forms map one to one, so a reply never names a form that
/// the holder did not report.
pub(crate) fn process_end(end: ShellEnd) -> ProcessEnd {
    match end {
        ShellEnd::Signal(number) => ProcessEnd::Signal { number },
        ShellEnd::Code(code) => ProcessEnd::Exited { code },
        ShellEnd::RunningPid(pid) => ProcessEnd::StillRunning { pid },
    }
}

/// Map the end of a stopped exec child to the end form of a reply.
///
/// The two forms map one to one, so a reply never names a form that the
/// holder did not report.
pub(crate) fn child_process_end(end: ChildEnd) -> ProcessEnd {
    match end {
        ChildEnd::Signal(number) => ProcessEnd::Signal { number },
        ChildEnd::Code(code) => ProcessEnd::Exited { code },
    }
}

/// Send one error message on a stream.
async fn send_error(sender: &StreamSender, code: &str) {
    if let Ok(body) = session_msg::encode(&error_msg(code)) {
        let _ = sender.send(body).await;
    }
}

/// Build an error message of one code.
fn error_msg(code: &str) -> SessionMsg {
    SessionMsg::Error {
        code: code.to_string(),
        id: None,
    }
}

/// The identity of the peer as the holder reads it.
///
/// The display name comes from the trust store of this Service. A name
/// over the bound of the protocol keeps its first characters.
pub(crate) fn controller_of(peer: &DeviceId, name: &str) -> ControllerInfo {
    let mut bounded = String::new();
    for character in name.chars() {
        if bounded.len() + character.len_utf8() > MAX_NAME_BYTES {
            break;
        }
        bounded.push(character);
    }
    ControllerInfo {
        id: peer.full(),
        short_id: peer.short(),
        name: bounded,
    }
}

/// The state of one relayed flow.
///
/// The flow ends with the last message of its request. A holder that
/// closes the connection after that end is no fault. A holder that
/// closes it before that end is lost.
///
/// The flow also decides which messages of the Controller it takes. An
/// attach takes `input`, `resize`, `scrollback`, `continue`, and `detach`
/// after `attached`. A streamed exec takes `exec_stop` from its start
/// until its end, as the exec rule of the wire allows. At any other time
/// the Controller sends nothing.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Flow {
    /// The Controller messages that the operation of the request has.
    operation: Operation,
    /// Whether the request carries an attach flow or a streamed exec.
    streams: bool,
    /// Whether the request starts a process: a new terminal session or
    /// an exec child.
    starts: bool,
    /// Whether the holder answered that a new terminal session started.
    session_started: bool,
    /// Whether the stream part of the flow started.
    streaming: bool,
    /// Whether the Controller may send the messages of the operation.
    open: bool,
    /// Whether the last message of the flow went out.
    pub(crate) finished: bool,
}

/// The kind of Controller messages that one operation has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operation {
    /// An attach: keys, sizes, scrollback, `continue`, and `detach`.
    Attach,
    /// A streamed exec: `exec_stop`.
    Exec,
    /// A request with an answer alone.
    Answer,
}

impl Flow {
    /// The flow of one request.
    pub(crate) fn new(request: &SessionMsg) -> Self {
        let streams = matches!(
            request,
            SessionMsg::SessionAttach { .. }
                | SessionMsg::SessionNew { attach: true, .. }
                | SessionMsg::ExecStart { .. }
                | SessionMsg::ExecResult { .. }
        );
        let operation = match request {
            SessionMsg::SessionAttach { .. } | SessionMsg::SessionNew { attach: true, .. } => {
                Operation::Attach
            }
            SessionMsg::ExecStart { .. } => Operation::Exec,
            _ => Operation::Answer,
        };
        let starts = matches!(
            request,
            SessionMsg::SessionNew { .. } | SessionMsg::ExecStart { .. }
        );
        Self {
            operation,
            streams,
            starts,
            session_started: false,
            streaming: false,
            // The Controller may stop an exec at any time after its
            // start. An attach opens only with `attached`.
            open: operation == Operation::Exec,
            finished: false,
        }
    }

    /// Report whether the request of the flow starts a process.
    pub(crate) fn starts(&self) -> bool {
        self.starts
    }

    /// Report whether the flow is an attach.
    pub(crate) fn attaches(&self) -> bool {
        self.operation == Operation::Attach
    }

    /// Report whether the flow is in flight now.
    ///
    /// A request that starts a process is in flight until its answer. A
    /// new terminal session then stays; a close does not wait for its
    /// attach. An exec stays in flight until its end, so a close waits
    /// for the end of a streamed child.
    pub(crate) fn in_flight(&self) -> bool {
        self.starts
            && !self.finished
            && (self.operation == Operation::Exec || !self.session_started)
    }

    /// Report whether the flow admits one message of the Controller now.
    pub(crate) fn admits(&self, message: &SessionMsg) -> bool {
        if !self.open || self.finished {
            return false;
        }
        match self.operation {
            Operation::Attach => matches!(
                message,
                SessionMsg::Input { .. }
                    | SessionMsg::Resize { .. }
                    | SessionMsg::Scrollback { .. }
                    | SessionMsg::Continue {}
                    | SessionMsg::Detach {}
            ),
            Operation::Exec => matches!(message, SessionMsg::ExecStop {}),
            Operation::Answer => false,
        }
    }

    /// Record one message of the Target.
    pub(crate) fn observe(&mut self, message: &SessionMsg) {
        match message {
            SessionMsg::Sessions { more, .. }
            | SessionMsg::SessionsMore { more, .. }
            | SessionMsg::SessionInfo { more, .. }
            | SessionMsg::SessionInfoMore { more, .. } => self.finished = !more,
            SessionMsg::SessionStopped { .. }
            | SessionMsg::ExecQueued { .. }
            | SessionMsg::ExecExit { .. }
            | SessionMsg::Detached { .. }
            | SessionMsg::SessionExit { .. } => self.finished = true,
            SessionMsg::SessionStarted { .. } => {
                self.session_started = true;
                self.streaming = self.streams;
                self.finished = !self.streams;
            }
            SessionMsg::Attached { .. } => {
                self.streaming = true;
                self.open |= self.operation == Operation::Attach;
            }
            SessionMsg::ExecStarted { .. } => self.streaming = true,
            // An error before the stream part ends the flow. A lost holder
            // ends it at any time. Another error during an attach, such as
            // a refused size, keeps the attach.
            SessionMsg::Error { code, .. } => {
                self.finished = !self.streaming || code == ERR_HOLDER_LOST;
            }
            _ => {}
        }
    }
}

impl Provider for TerminalService {
    fn capability(&self) -> Capability {
        Capability::Terminal
    }
}

impl HolderStop for TerminalService {
    /// Stop one terminal session through the holder.
    ///
    /// The Service connects to the running holder. It sends
    /// `session_stop` with the ID selector of the session: `$` and the
    /// ID. A bare word would name a session by its name. It sets no
    /// Controller: the owner of the Point asks on the local host. The
    /// holder closes the pty and reports how the shell ended. The mirror
    /// then drops the session before the answer.
    ///
    /// No holder, and a session that the holder no longer holds, give
    /// the not-found error: the session is gone. Every other fault of
    /// the holder gives its error code.
    async fn stop_session(&self, id: &str) -> Result<ProcessEnd, ProcessStopError> {
        let not_found = || ProcessStopError::from(crate::ProcessNotFound { id: id.to_string() });
        let holder = |code: &str| ProcessStopError::Holder {
            code: code.to_string(),
        };
        let mut connection = match connect(&self.data_dir).await {
            Ok(connection) => connection,
            Err(HolderError::NotRunning { .. }) => return Err(not_found()),
            Err(error) => return Err(holder(error.code().unwrap_or(ERR_HOLDER_UNAVAILABLE))),
        };
        let request = SessionMsg::SessionStop {
            session: id_selector(id),
            controller: None,
        };
        if connection.send(&request).await.is_err() {
            return Err(holder(ERR_HOLDER_LOST));
        }
        match connection.recv().await {
            Ok(SessionMsg::SessionStopped { session, shell_end }) => {
                self.mirror.settle(&session, false).await;
                Ok(process_end(shell_end))
            }
            Ok(SessionMsg::Error { code, .. }) if code == ERR_SESSION_NOT_FOUND => Err(not_found()),
            Ok(SessionMsg::Error { code, .. }) => Err(ProcessStopError::Holder { code }),
            // A holder that ends, or that answers out of order, is lost to
            // this request.
            _ => Err(holder(ERR_HOLDER_LOST)),
        }
    }

    /// End one exec child through the holder.
    ///
    /// The Service connects to the running holder and sends `child_stop`
    /// with the child ID. The holder ends the process group of the child
    /// by the group rule. It reports how the child ended: by a signal, or
    /// by itself with its own code. The mirror then drops the child before
    /// the answer.
    ///
    /// No holder, and an ID that names no running child, give the
    /// not-found error: the child is gone. Every other fault of the holder
    /// gives its error code.
    async fn stop_child(&self, id: &str) -> Result<ProcessEnd, ProcessStopError> {
        let not_found = || ProcessStopError::from(crate::ProcessNotFound { id: id.to_string() });
        let holder = |code: &str| ProcessStopError::Holder {
            code: code.to_string(),
        };
        let mut connection = match connect(&self.data_dir).await {
            Ok(connection) => connection,
            Err(HolderError::NotRunning { .. }) => return Err(not_found()),
            Err(error) => return Err(holder(error.code().unwrap_or(ERR_HOLDER_UNAVAILABLE))),
        };
        let request = SessionMsg::ChildStop { id: id.to_string() };
        if connection.send(&request).await.is_err() {
            return Err(holder(ERR_HOLDER_LOST));
        }
        match connection.recv().await {
            Ok(SessionMsg::ChildStopped { id: stopped, end }) if stopped == id => {
                self.mirror.settle(id, false).await;
                Ok(child_process_end(end))
            }
            Ok(SessionMsg::Error { code, .. }) if code == ERR_PROCESS_NOT_FOUND => Err(not_found()),
            Ok(SessionMsg::Error { code, .. }) => Err(ProcessStopError::Holder { code }),
            // A holder that ends, or that answers out of order, is lost to
            // this request.
            _ => Err(holder(ERR_HOLDER_LOST)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{STREAM_CONTROL_DEPTH, STREAM_INBOUND_DEPTH, STREAM_OUTBOUND_DEPTH, StreamControl};
    use lptr_cap_terminal::session_msg::{ChildSummary, MAX_DATA_BYTES, encode};
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::sync::oneshot;
    use tokio::time::Instant;

    /// The session end of one stream, driven by the test.
    struct FakeSession {
        /// The bodies that the relay sends to the Controller.
        data: mpsc::Receiver<Vec<u8>>,
        /// The events of the Controller for the relay.
        events: mpsc::Sender<StreamEvent>,
        /// The number of protocol violations that the relay reported.
        violations: Arc<AtomicU64>,
        /// The bytes that the relay gave back as credit.
        granted: Arc<AtomicU64>,
        /// The number of closes that the relay asked for.
        closes: Arc<AtomicU64>,
    }

    /// Build one stream: the handle for the relay and the session end.
    ///
    /// A task takes the control messages of the relay, so a credit report
    /// never holds the relay.
    fn stream(id: u32) -> (StreamHandle, FakeSession) {
        let (data_tx, data_rx) = mpsc::channel(STREAM_OUTBOUND_DEPTH);
        let (control_tx, mut control_rx) = mpsc::channel::<StreamControl>(STREAM_CONTROL_DEPTH);
        let (event_tx, event_rx) = mpsc::channel(STREAM_INBOUND_DEPTH);
        let violations = Arc::new(AtomicU64::new(0));
        let granted = Arc::new(AtomicU64::new(0));
        let closes = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&violations);
        let credit = Arc::clone(&granted);
        let closed = Arc::clone(&closes);
        tokio::spawn(async move {
            while let Some(control) = control_rx.recv().await {
                match control {
                    StreamControl::Violation => {
                        counter.fetch_add(1, Ordering::SeqCst);
                    }
                    StreamControl::Consumed(bytes) => {
                        credit.fetch_add(u64::from(bytes), Ordering::SeqCst);
                    }
                    // The drop of the answer sender ends the wait of the
                    // relay, as the end of a session does.
                    StreamControl::Close(_) => {
                        closed.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        });
        let handle = StreamHandle {
            id,
            sender: StreamSender {
                data: data_tx,
                control: control_tx,
            },
            receiver: StreamReceiver { rx: event_rx },
        };
        let session = FakeSession {
            data: data_rx,
            events: event_tx,
            violations,
            granted,
            closes,
        };
        (handle, session)
    }

    /// Encode one message of the session protocol.
    fn body(msg: &SessionMsg) -> Vec<u8> {
        encode(msg).expect("the message must encode")
    }

    /// The attach request of a client of 80 by 24.
    fn attach() -> Vec<u8> {
        body(&SessionMsg::SessionAttach {
            session: "load".to_string(),
            cols: Some(80),
            rows: Some(24),
            control: false,
            controller: None,
            rejoin: None,
        })
    }

    /// A stream without credit stops the reads of its holder connection,
    /// and the other stream and the pane go on.
    ///
    /// A real holder runs in this process with one session. Stream A
    /// attaches and never returns credit. Stream B attaches, returns the
    /// credit of each message, and runs a command that writes 4 MB of
    /// UTF-8 text. B reads the whole output up to its end mark, so the
    /// pane and B go on. A carries at most the start window of 1 MiB. Each
    /// output event on B holds at most 32 768 bytes and ends on a UTF-8
    /// edge.
    ///
    /// The typed keys are ASCII, and octal escapes give the UTF-8 text.
    /// A shell with readline and no UTF-8 locale reads a high byte as a
    /// Meta key. The bash of macOS as `/bin/sh` then edits the typed line
    /// and never runs it.
    ///
    /// B looks for the end mark in the tail of its output alone. The end
    /// mark ends the output, so the last event and the few bytes before
    /// it hold it. A scan of the whole output at each event costs time in
    /// the square of the output. A pty of macOS gives 1024 bytes per read,
    /// so that cost made B fall behind there.
    ///
    /// B acts as a real attach client. A `pause` gets a `continue`, and
    /// the snapshot after it can show the end mark. A paused B thus never
    /// holds the test until its bound. It then misses output, and the size
    /// assertion names the pauses.
    ///
    /// Falsification: let `read_holder` take no credit before a read. A
    /// then carries the whole output, and the window assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn relay_respects_credit() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let holder_dir = data_dir.clone();
        let holder = tokio::spawn(async move {
            lptr_cap_terminal::holder::serve_until(&holder_dir, async {
                let _ = stop_rx.await;
            })
            .await
        });
        let socket = lptr_cap_terminal::holder::socket::socket_path(&data_dir);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !socket.exists() {
            assert!(Instant::now() < deadline, "the holder must bind its socket");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut setup = connect(&data_dir).await.expect("the holder must answer");
        setup
            .send(&SessionMsg::SessionNew {
                name: Some("load".to_string()),
                cwd: Some(tmp.path().display().to_string()),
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

        let service = Arc::new(TerminalService::new(
            Arc::new(ProcessRegistry::new()),
            data_dir.clone(),
        ));
        let peer = DeviceId::from_spki(&[7u8; 91]);

        // Stream A: the Controller takes every body and returns no credit.
        let (handle_a, mut stalled) = stream(1);
        service.serve(handle_a, peer.clone(), "stalled".to_string());
        stalled
            .events
            .send(StreamEvent::Data(attach()))
            .await
            .expect("the request must reach the relay");
        let carried = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&carried);
        let drain = tokio::spawn(async move {
            while let Some(body) = stalled.data.recv().await {
                counter.fetch_add(u64::from(data_charge(body.len())), Ordering::SeqCst);
            }
        });

        // Stream B: the Controller returns the credit of each body.
        let (handle_b, mut reading) = stream(3);
        service.serve(handle_b, peer, "reading".to_string());
        reading
            .events
            .send(StreamEvent::Data(attach()))
            .await
            .expect("the request must reach the relay");
        let mut output = Vec::new();
        let mut typed = false;
        let mut events = 0usize;
        let mut pauses = 0usize;
        let mut snapshot_end = false;
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let tail = &output[output.len().saturating_sub(MAX_DATA_BYTES + 8)..];
            if snapshot_end || String::from_utf8_lossy(tail).contains("END-42") {
                break;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let body = tokio::time::timeout(left, reading.data.recv())
                .await
                .expect("stream B must go on")
                .expect("stream B must stay open");
            let charge = data_charge(body.len());
            match session_msg::decode(&body).expect("each body must decode") {
                SessionMsg::Pause { .. } => {
                    pauses += 1;
                    reading
                        .events
                        .send(StreamEvent::Data(body_of(&SessionMsg::Continue {})))
                        .await
                        .expect("the continue must reach the relay");
                }
                SessionMsg::Snapshot { data, .. } | SessionMsg::SnapshotMore { data, .. }
                    if typed =>
                {
                    snapshot_end |= String::from_utf8_lossy(&data).contains("END-42");
                }
                SessionMsg::Snapshot { .. } if !typed => {
                    typed = true;
                    // The octal escapes give each line the text `text é 漢字 ✓`.
                    let command = "yes \"$(printf 'text \\303\\251 \\346\\274\\242\\345\\255\\227 \\342\\234\\223')\" | head -n 200000; echo END-$((6*7))\r";
                    let input = SessionMsg::Input {
                        pane: 1,
                        data: command.as_bytes().to_vec(),
                    };
                    reading
                        .events
                        .send(StreamEvent::Data(body_of(&input)))
                        .await
                        .expect("the keys must reach the relay");
                }
                SessionMsg::Output { data, .. } => {
                    events += 1;
                    assert!(
                        data.len() <= MAX_DATA_BYTES,
                        "an event of {} bytes",
                        data.len()
                    );
                    assert!(
                        std::str::from_utf8(&data).is_ok(),
                        "each event ends on a UTF-8 edge"
                    );
                    output.extend_from_slice(&data);
                }
                _ => {}
            }
            reading
                .events
                .send(StreamEvent::Credit(charge))
                .await
                .expect("the credit must reach the relay");
        }
        assert!(
            output.len() > 4_000_000,
            "the pane wrote the whole command: {} bytes, {pauses} pauses",
            output.len()
        );
        assert!(events > 100, "the output came in many events");
        let line = "text é 漢字 ✓\r\n".as_bytes();
        assert!(
            output.windows(line.len()).any(|window| window == line),
            "the pane wrote the UTF-8 line"
        );

        // Stream A carried the start window at most, and nearly all of it.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let window = u64::from(INITIAL_STREAM_CREDIT);
        let carried = carried.load(Ordering::SeqCst);
        assert!(
            carried <= window,
            "stream A carried {carried} bytes of credit"
        );
        assert!(
            carried > window - 2 * u64::from(data_charge(MAX_BODY_BYTES)),
            "stream A read up to its window: {carried}"
        );

        let _ = reading.events.send(StreamEvent::Closed).await;
        drain.abort();
        let _ = stop_tx.send(());
        tokio::time::timeout(Duration::from_secs(10), holder)
            .await
            .expect("the holder must stop")
            .expect("the holder task must end")
            .expect("the holder must end in order");
    }

    /// Encode one message of the session protocol.
    fn body_of(msg: &SessionMsg) -> Vec<u8> {
        body(msg)
    }

    /// A flow admits the messages of the Controller by its operation and
    /// its state.
    ///
    /// An attach admits `input`, `resize`, `scrollback`, `continue`, and
    /// `detach` after `attached`, and nothing before it or after its end.
    /// A streamed exec admits `exec_stop` from its start, also before
    /// `exec_started`, until `exec_exit`. A list, a show, a stop, and a
    /// start without an attach admit nothing.
    ///
    /// Falsification: let `admits` take every client message at any time.
    /// The `input` after a list is then admitted, and its assertion goes
    /// RED. Open an exec flow only at `exec_started`, and the early
    /// `exec_stop` assertion goes RED.
    #[test]
    fn flow_admits_by_operation_and_state() {
        let keys = SessionMsg::Input {
            pane: 1,
            data: b"x".to_vec(),
        };
        let attach_messages = [
            keys.clone(),
            SessionMsg::Resize { cols: 80, rows: 24 },
            SessionMsg::Scrollback {
                id: 1,
                pane: 1,
                start: 0,
                count: 1,
            },
            SessionMsg::Continue {},
            SessionMsg::Detach {},
        ];
        let attached = SessionMsg::Attached {
            session: "abcd1234".to_string(),
            name: "0".to_string(),
            pane: 1,
            client: 1,
        };

        let list = Flow::new(&SessionMsg::SessionList { controller: None });
        assert!(!list.admits(&keys), "a list takes no keys");
        assert!(!list.admits(&SessionMsg::Detach {}));

        let request = session_msg::decode(&attach()).expect("the request must decode");
        let mut flow = Flow::new(&request);
        for message in &attach_messages {
            assert!(!flow.admits(message), "before attached: {message:?}");
        }
        flow.observe(&attached);
        for message in &attach_messages {
            assert!(flow.admits(message), "during the attach: {message:?}");
        }
        assert!(
            !flow.admits(&SessionMsg::ExecStop {}),
            "no exec in an attach"
        );
        flow.observe(&SessionMsg::Detached {
            reason: "detach".to_string(),
        });
        assert!(!flow.admits(&keys), "after the end");

        let mut created = Flow::new(&SessionMsg::SessionNew {
            name: None,
            cwd: None,
            shell: None,
            cols: 80,
            rows: 24,
            attach: true,
            controller: None,
            kind: None,
            agent: None,
            program: None,
        });
        created.observe(&SessionMsg::SessionStarted {
            session: "abcd1234".to_string(),
            name: "0".to_string(),
            pane: 1,
        });
        assert!(!created.admits(&keys), "started but not attached");
        created.observe(&attached);
        assert!(created.admits(&keys));

        let mut detached_new = Flow::new(&SessionMsg::SessionNew {
            name: None,
            cwd: None,
            shell: None,
            cols: 80,
            rows: 24,
            attach: false,
            controller: None,
            kind: None,
            agent: None,
            program: None,
        });
        detached_new.observe(&attached);
        assert!(!detached_new.admits(&keys), "a start without an attach");

        let mut exec = Flow::new(&SessionMsg::ExecStart {
            session: None,
            run_async: false,
            words: vec!["true".to_string()],
            cwd: None,
            controller: None,
        });
        assert!(
            exec.admits(&SessionMsg::ExecStop {}),
            "an exec takes exec_stop before exec_started"
        );
        assert!(!exec.admits(&keys), "an exec takes no attach message");
        exec.observe(&SessionMsg::ExecStarted {
            id: "p1".to_string(),
            handle: None,
        });
        assert!(exec.admits(&SessionMsg::ExecStop {}));
        assert!(!exec.admits(&keys), "an exec takes no attach message");
        exec.observe(&SessionMsg::ExecExit {
            code: Some(0),
            signal: None,
        });
        assert!(
            !exec.admits(&SessionMsg::ExecStop {}),
            "an exec that ended takes nothing"
        );
    }

    /// The relay closes the Session for a message that its flow does not
    /// admit.
    ///
    /// Keys right after a list request give a protocol violation. A
    /// scripted holder takes that list and never answers it. The flow is
    /// thus still open when the relay reads the keys. The keys never reach
    /// the holder. A real holder then runs in this process with one
    /// session. `exec_stop` during an attach gives a violation. Keys and a
    /// detach during an attach give none, and the attach ends with
    /// `detached`.
    ///
    /// Falsification: let the relay check only that a message is a
    /// Controller message. The keys after the list then pass, and the
    /// first violation assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relay_refuses_messages_out_of_the_flow() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let holder_dir = data_dir.clone();
        let holder = tokio::spawn(async move {
            lptr_cap_terminal::holder::serve_until(&holder_dir, async {
                let _ = stop_rx.await;
            })
            .await
        });
        let socket = lptr_cap_terminal::holder::socket::socket_path(&data_dir);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !socket.exists() {
            assert!(Instant::now() < deadline, "the holder must bind its socket");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut setup = connect(&data_dir).await.expect("the holder must answer");
        setup
            .send(&SessionMsg::SessionNew {
                name: Some("load".to_string()),
                cwd: Some(tmp.path().display().to_string()),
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
        let service = Arc::new(TerminalService::new(
            Arc::new(ProcessRegistry::new()),
            data_dir.clone(),
        ));
        let peer = DeviceId::from_spki(&[7u8; 91]);
        let violated = |session: &FakeSession| session.violations.load(Ordering::SeqCst);
        let wait_violation = |session: &FakeSession| {
            let violations = Arc::clone(&session.violations);
            async move {
                let deadline = Instant::now() + Duration::from_secs(10);
                while violations.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                violations.load(Ordering::SeqCst)
            }
        };
        let keys = body(&SessionMsg::Input {
            pane: 1,
            data: b"true\r".to_vec(),
        });

        // Keys right after a list. The answer of a real holder ends the
        // flow, and the relay then reads the stream no more. A scripted
        // holder that never answers keeps the list open for the keys.
        let list_dir = tmp.path().join("list");
        let (_list_holder, mut list_sides) = relay_holder(&list_dir);
        let list_service = Arc::new(TerminalService::new(
            Arc::new(ProcessRegistry::new()),
            list_dir,
        ));
        let (handle, listing) = stream(1);
        list_service.serve(handle, peer.clone(), "list".to_string());
        let list = body(&SessionMsg::SessionList { controller: None });
        listing
            .events
            .send(StreamEvent::Data(list))
            .await
            .expect("the request must reach the relay");
        let mut unanswered = next_side(&mut list_sides).await;
        assert!(
            matches!(unanswered.request, SessionMsg::SessionList { .. }),
            "the list reaches the holder: {:?}",
            unanswered.request
        );
        listing
            .events
            .send(StreamEvent::Data(keys.clone()))
            .await
            .expect("the keys must reach the relay");
        assert_eq!(wait_violation(&listing).await, 1, "keys after a list");
        assert_eq!(
            unanswered.read_to_end().await,
            Vec::<SessionMsg>::new(),
            "the keys never reach the holder"
        );

        // `exec_stop` during an attach.
        let (handle, mut attaching) = stream(3);
        service.serve(handle, peer.clone(), "attach".to_string());
        attaching
            .events
            .send(StreamEvent::Data(attach()))
            .await
            .expect("the request must reach the relay");
        wait_for(&mut attaching, "attached").await;
        attaching
            .events
            .send(StreamEvent::Data(body(&SessionMsg::ExecStop {})))
            .await
            .expect("the message must reach the relay");
        assert_eq!(
            wait_violation(&attaching).await,
            1,
            "exec_stop in an attach"
        );

        // Keys and a detach during an attach.
        let (handle, mut typing) = stream(5);
        service.serve(handle, peer, "typing".to_string());
        typing
            .events
            .send(StreamEvent::Data(attach()))
            .await
            .expect("the request must reach the relay");
        wait_for(&mut typing, "attached").await;
        typing
            .events
            .send(StreamEvent::Data(keys))
            .await
            .expect("the keys must reach the relay");
        typing
            .events
            .send(StreamEvent::Data(body(&SessionMsg::Detach {})))
            .await
            .expect("the detach must reach the relay");
        wait_for(&mut typing, "detached").await;
        assert_eq!(violated(&typing), 0, "an attach takes keys and a detach");

        let _ = stop_tx.send(());
        tokio::time::timeout(Duration::from_secs(10), holder)
            .await
            .expect("the holder must stop")
            .expect("the holder task must end")
            .expect("the holder must end in order");
    }

    /// The end of the Controller stream closes the holder connection, also
    /// while a write to the holder waits.
    ///
    /// A real holder runs in this process. The shell puts the pty in raw
    /// mode and runs `sleep`, so nothing reads the keys. The Controller
    /// attaches and sends keys until the relay gives back no more credit.
    /// The write to the holder then waits. The Controller stream then
    /// ends. Within one second the holder lists the session with no
    /// attached client, and the session still runs.
    ///
    /// Falsification: write each body to the holder inside the loop of
    /// the relay again. The relay then reads the end of the stream only
    /// after the write ends, and the one-second assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stream_end_closes_the_holder_connection() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let holder_dir = data_dir.clone();
        let holder = tokio::spawn(async move {
            lptr_cap_terminal::holder::serve_until(&holder_dir, async {
                let _ = stop_rx.await;
            })
            .await
        });
        let socket = lptr_cap_terminal::holder::socket::socket_path(&data_dir);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !socket.exists() {
            assert!(Instant::now() < deadline, "the holder must bind its socket");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut setup = connect(&data_dir).await.expect("the holder must answer");
        setup
            .send(&SessionMsg::SessionNew {
                name: Some("load".to_string()),
                cwd: Some(tmp.path().display().to_string()),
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
        let service = Arc::new(TerminalService::new(
            Arc::new(ProcessRegistry::new()),
            data_dir.clone(),
        ));
        let peer = DeviceId::from_spki(&[7u8; 91]);

        let (handle, mut controller) = stream(1);
        service.serve(handle, peer, "typing".to_string());
        controller
            .events
            .send(StreamEvent::Data(attach()))
            .await
            .expect("the request must reach the relay");
        wait_for(&mut controller, "snapshot").await;
        let stuck = SessionMsg::Input {
            pane: 1,
            data: b"stty raw -echo; printf 'stuck-%d' $((6*7)); exec sleep 1000\r".to_vec(),
        };
        controller
            .events
            .send(StreamEvent::Data(body(&stuck)))
            .await
            .expect("the keys must reach the relay");
        wait_for_output(&mut controller, "stuck-42").await;

        // Each body gives its credit back after its write to the holder.
        // A body without that credit waits in the write.
        let keys = body(&SessionMsg::Input {
            pane: 1,
            data: vec![b'k'; MAX_DATA_BYTES],
        });
        let mut waiting = false;
        for _ in 0..256 {
            let before = controller.granted.load(Ordering::SeqCst);
            controller
                .events
                .send(StreamEvent::Data(keys.clone()))
                .await
                .expect("the keys must reach the relay");
            let deadline = Instant::now() + Duration::from_millis(500);
            while controller.granted.load(Ordering::SeqCst) == before && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            if controller.granted.load(Ordering::SeqCst) == before {
                waiting = true;
                break;
            }
        }
        assert!(waiting, "a write to the holder must wait");
        assert_eq!(attached_of(&data_dir, "load").await, Some(1));

        controller
            .events
            .send(StreamEvent::Closed)
            .await
            .expect("the end must reach the relay");
        let closed = Instant::now();
        let deadline = closed + Duration::from_secs(5);
        while attached_of(&data_dir, "load").await != Some(0) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let took = closed.elapsed();
        assert_eq!(
            attached_of(&data_dir, "load").await,
            Some(0),
            "the client must leave"
        );
        assert!(
            took < Duration::from_secs(1),
            "the client left after {took:?}"
        );
        assert_eq!(controller.violations.load(Ordering::SeqCst), 0);

        let _ = stop_tx.send(());
        tokio::time::timeout(Duration::from_secs(10), holder)
            .await
            .expect("the holder must stop")
            .expect("the holder task must end")
            .expect("the holder must end in order");
    }

    /// A revoke closes every flow of the peer at once, and the peer then
    /// types into no pane.
    ///
    /// A real holder runs in this process with the session `load`. The
    /// revoked peer attaches on stream A and opens stream C with no
    /// request yet. Another peer attaches on stream B. The close of the
    /// flows of the revoked peer counts two flows. Within one second the
    /// holder lists one client, and the session stays. Both streams of the
    /// peer end, each with one close and no error message, so no
    /// `holder_lost`. The peer then keeps sending: keys that create a
    /// file on stream A, and a request on stream C. The Service takes
    /// neither. Stream B still types into the pane, and the file of the
    /// peer never appears. A second close of the peer finds no flow. The
    /// close of the other peer ends stream B. The flow table is then
    /// empty.
    ///
    /// Falsification: let `close_flows_of` send no close signal. Stream A
    /// then stays attached, and the one-second assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn revoke_closes_the_flows_of_the_peer_only() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (stop_tx, holder) = run_holder(&data_dir).await;
        new_load_session(&data_dir, tmp.path()).await;
        let service = Arc::new(TerminalService::new(
            Arc::new(ProcessRegistry::new()),
            data_dir.clone(),
        ));
        let revoked = DeviceId::from_spki(&[7u8; 91]);
        let other = DeviceId::from_spki(&[8u8; 91]);

        let (handle, mut attach_a) = stream(1);
        service.serve(handle, revoked.clone(), "revoked".to_string());
        attach_a
            .events
            .send(StreamEvent::Data(attach()))
            .await
            .expect("the request must reach the relay");
        wait_for(&mut attach_a, "snapshot").await;
        let (handle, mut attach_b) = stream(3);
        service.serve(handle, other.clone(), "other".to_string());
        attach_b
            .events
            .send(StreamEvent::Data(attach()))
            .await
            .expect("the request must reach the relay");
        wait_for(&mut attach_b, "snapshot").await;
        let (handle, mut idle_c) = stream(5);
        service.serve(handle, revoked.clone(), "revoked".to_string());
        assert_eq!(attached_of(&data_dir, "load").await, Some(2));

        let closed_at = Instant::now();
        assert_eq!(service.close_flows_of(&revoked), 2, "two flows of the peer");
        let deadline = closed_at + Duration::from_secs(5);
        while attached_of(&data_dir, "load").await != Some(1) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let took = closed_at.elapsed();
        assert_eq!(
            attached_of(&data_dir, "load").await,
            Some(1),
            "the client of the peer must leave, and the session must stay"
        );
        assert!(
            took < Duration::from_secs(1),
            "the client left after {took:?}"
        );
        for (label, session) in [("attach", &mut attach_a), ("idle", &mut idle_c)] {
            let messages = drain_to_end(session).await;
            assert!(
                !messages
                    .iter()
                    .any(|message| matches!(message, SessionMsg::Error { .. })),
                "the {label} stream ends with no error: {messages:?}"
            );
            assert_eq!(
                session.closes.load(Ordering::SeqCst),
                1,
                "the {label} stream asks for one close"
            );
        }

        // The hostile peer keeps sending on its streams.
        let typed = tmp.path().join("typed-by-the-revoked-peer");
        let keys = body(&SessionMsg::Input {
            pane: 1,
            data: format!("touch {}\r", typed.display()).into_bytes(),
        });
        assert!(
            attach_a.events.send(StreamEvent::Data(keys)).await.is_err(),
            "the Service must take no key of the peer"
        );
        assert!(
            idle_c
                .events
                .send(StreamEvent::Data(attach()))
                .await
                .is_err(),
            "the Service must take no request of the peer"
        );
        let proof = tmp.path().join("typed-by-the-other-peer");
        attach_b
            .events
            .send(StreamEvent::Data(body(&SessionMsg::Input {
                pane: 1,
                data: format!("touch {}; echo other-$((6*7))\r", proof.display()).into_bytes(),
            })))
            .await
            .expect("the keys must reach the relay");
        wait_for_output(&mut attach_b, "other-42").await;
        assert!(proof.exists(), "the pane runs the keys of the other peer");
        assert!(
            !typed.exists(),
            "no key of the revoked peer reached the pane"
        );
        for session in [&attach_a, &attach_b, &idle_c] {
            assert_eq!(session.violations.load(Ordering::SeqCst), 0);
        }

        assert_eq!(
            service.close_flows_of(&revoked),
            0,
            "no flow of the peer is left"
        );
        assert_eq!(
            service.close_flows_of(&other),
            1,
            "the flow of the other peer"
        );
        drain_to_end(&mut attach_b).await;
        assert_eq!(attached_of(&data_dir, "load").await, Some(0));
        let deadline = Instant::now() + Duration::from_secs(5);
        let empty = || {
            service
                .flows
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .open
                .is_empty()
        };
        while !empty() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(empty(), "every flow leaves the table at its end");

        stop_holder(stop_tx, holder).await;
    }

    /// The start message of the earlier exec form is a protocol
    /// violation, and its command never runs.
    ///
    /// A hostile Controller sends that message as the first message of a
    /// stream. Its command would create a file. The Service reports one
    /// violation and answers nothing. No registry entry appears, and the
    /// file never appears.
    ///
    /// Falsification: let `serve` close a stream with an unknown first
    /// message without the violation. The violation assertion then goes
    /// RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_earlier_exec_start_is_a_violation() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let service = Arc::new(TerminalService::new(
            Arc::new(ProcessRegistry::new()),
            tmp.path().join("data"),
        ));
        let marker = tmp.path().join("run-by-the-earlier-form");
        // The earlier form: `exec_start` with its words alone. The
        // codec of this crate no longer holds that form. Thus the case
        // writes the body by hand, as a hostile peer does.
        let text = |word: &str| ciborium::Value::Text(word.to_string());
        let mut start = Vec::new();
        ciborium::into_writer(
            &ciborium::Value::Map(vec![
                (text("type"), text("exec_start")),
                (
                    text("words"),
                    ciborium::Value::Array(vec![text(&format!("touch {}", marker.display()))]),
                ),
            ]),
            &mut start,
        )
        .expect("the body must encode");
        let (handle, mut hostile) = stream(1);
        service.serve(
            handle,
            DeviceId::from_spki(&[7u8; 91]),
            "hostile".to_string(),
        );
        hostile
            .events
            .send(StreamEvent::Data(start))
            .await
            .expect("the message must reach the Service");
        let messages = drain_to_end(&mut hostile).await;
        assert!(messages.is_empty(), "no answer: {messages:?}");
        let deadline = Instant::now() + Duration::from_secs(5);
        while hostile.violations.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            hostile.violations.load(Ordering::SeqCst),
            1,
            "the earlier form is a protocol violation"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(service.processes().row_count(), 0, "no registry row");
        assert!(
            !marker.exists(),
            "the command of the earlier form never runs"
        );
    }

    /// An old Target closes the Session at a request that its codec does
    /// not know. A Target of an earlier build meets `holder_restart` so.
    ///
    /// A Target of build A has no `holder_restart` in its codec. This
    /// build has it, so the case sends a request whose type this build
    /// does not know. The body has the form of a new holder request. The
    /// Service reports one protocol violation and answers nothing. The
    /// Session protocol version of the preamble stays 5: the new requests
    /// change no wire version.
    ///
    /// Falsification: let `serve` close a stream with an unknown first
    /// message without the violation. The violation assertion then goes
    /// RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_old_target_closes_the_session_on_holder_restart() {
        assert_eq!(lptr_proto::PROTOCOL_VERSION, 5, "the wire version stays 5");
        let tmp = tempfile::tempdir().expect("the directory must open");
        let service = Arc::new(TerminalService::new(
            Arc::new(ProcessRegistry::new()),
            tmp.path().join("data"),
        ));
        let text = |word: &str| ciborium::Value::Text(word.to_string());
        let mut request = Vec::new();
        ciborium::into_writer(
            &ciborium::Value::Map(vec![
                (text("type"), text("holder_upgrade")),
                (text("exe"), text("/usr/local/bin/lptr")),
                (text("force"), ciborium::Value::Bool(false)),
                (text("dry_run"), ciborium::Value::Bool(false)),
            ]),
            &mut request,
        )
        .expect("the body must encode");
        assert!(
            session_msg::decode(&request).is_err(),
            "the codec does not know the request"
        );
        let (handle, mut controller) = stream(1);
        service.serve(
            handle,
            DeviceId::from_spki(&[8u8; 91]),
            "controller".to_string(),
        );
        controller
            .events
            .send(StreamEvent::Data(request))
            .await
            .expect("the request must reach the Service");
        let messages = drain_to_end(&mut controller).await;
        assert!(messages.is_empty(), "no answer: {messages:?}");
        let deadline = Instant::now() + Duration::from_secs(5);
        while controller.violations.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            controller.violations.load(Ordering::SeqCst),
            1,
            "the unknown request closes the Session as a protocol violation"
        );
    }

    /// A log sink in memory for the debug lines of one test.
    #[derive(Clone, Default)]
    struct LogSink(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogSink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// An exec child writes one start line and one end line, and no line
    /// holds a word of the command or the output.
    ///
    /// A streamed child and an asynchronous child run in the session
    /// `load`. The streamed child prints the marker of its second word.
    /// The first word of the asynchronous child is a secret assignment,
    /// `TOKEN=<marker>`. The debug log then holds one `exec start` line per
    /// child. The line holds the peer, the child, and the byte length, and
    /// no other field. It holds one `exec end` line per child with its exit
    /// code. The line of the streamed child comes before its exit reaches
    /// the Controller. No line holds a marker or a first word.
    ///
    /// Falsification: drop the `log_exec_start` call of `exec_started`.
    /// The streamed child then has no start line, and the count assertion
    /// goes RED. Let the feed follow the asynchronous children only. The
    /// streamed child then has no end line, and the first end assertion
    /// goes RED. Put the first word back in the start line. The field
    /// assertion goes RED.
    #[tokio::test]
    async fn exec_children_log_their_start_and_end() {
        let sink = LogSink::default();
        let writer = sink.clone();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::new("debug"))
                .with_writer(move || writer.clone())
                .with_target(false)
                .with_ansi(false)
                .finish(),
        );
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (stop_tx, holder) = run_holder(&data_dir).await;
        new_load_session(&data_dir, tmp.path()).await;
        let service = Arc::new(TerminalService::new(
            Arc::new(ProcessRegistry::new()),
            data_dir.clone(),
        ));
        let peer = DeviceId::from_spki(&[7u8; 91]);
        let exec = |run_async, words: [&str; 2]| {
            body(&SessionMsg::ExecStart {
                session: Some("load".to_string()),
                run_async,
                words: words.iter().map(ToString::to_string).collect(),
                cwd: None,
                controller: None,
            })
        };
        let mut ids = Vec::new();
        for (run_async, words) in [
            (false, ["echo", "streamed-marker-42"]),
            (true, ["TOKEN=queued-marker-42", "true"]),
        ] {
            let (handle, mut controller) = stream(1);
            service.serve(handle, peer.clone(), "peer".to_string());
            controller
                .events
                .send(StreamEvent::Data(exec(run_async, words)))
                .await
                .expect("the request must reach the relay");
            let messages = drain_to_end(&mut controller).await;
            let id = messages.iter().find_map(|message| match message {
                SessionMsg::ExecStarted { id, .. } | SessionMsg::ExecQueued { id, .. } => {
                    Some(id.clone())
                }
                _ => None,
            });
            ids.push(id.expect("the child must start"));
            if !run_async {
                let text =
                    String::from_utf8_lossy(&sink.0.lock().unwrap_or_else(PoisonError::into_inner))
                        .into_owned();
                assert!(
                    text.lines().any(|line| line.contains("exec end")),
                    "the end line comes before the exit reaches the Controller: {text}"
                );
                assert!(
                    messages.iter().any(|message| matches!(
                        message,
                        SessionMsg::ExecOutput { data, .. }
                            if String::from_utf8_lossy(data).contains("streamed-marker-42")
                    )),
                    "the child prints its marker: {messages:?}"
                );
            }
        }
        // The asynchronous child ends by itself, and the feed writes its
        // end line.
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            let text =
                String::from_utf8_lossy(&sink.0.lock().unwrap_or_else(PoisonError::into_inner))
                    .into_owned();
            if text.matches("exec end").count() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        stop_holder(stop_tx, holder).await;

        let text = String::from_utf8_lossy(&sink.0.lock().unwrap_or_else(PoisonError::into_inner))
            .into_owned();
        let starts: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("exec start"))
            .collect();
        let ends: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("exec end"))
            .collect();
        assert_eq!(starts.len(), 2, "one start line per child: {text}");
        assert_eq!(ends.len(), 2, "one end line per child: {text}");
        // The line ends with its three fields: no other field follows the
        // message.
        for (line, (id, bytes)) in starts.iter().zip([
            (&ids[0], "echo streamed-marker-42".len()),
            (&ids[1], "TOKEN=queued-marker-42 true".len()),
        ]) {
            let fields = format!(
                "exec start peer={} process={id} bytes={bytes}",
                peer.short()
            );
            assert!(
                line.ends_with(&fields),
                "the peer, the child, and the length alone: {line}"
            );
            for word in ["echo", "TOKEN", "true"] {
                assert!(!line.contains(word), "no word of the command: {line}");
            }
        }
        for id in &ids {
            let lines: Vec<&&str> = ends
                .iter()
                .filter(|line| line.contains(&format!("process={id}")))
                .collect();
            assert_eq!(lines.len(), 1, "one end line of {id}: {text}");
            assert!(lines[0].contains(&peer.short()), "the peer: {}", lines[0]);
            assert!(
                lines[0].contains("status=code 0"),
                "the exit code: {}",
                lines[0]
            );
        }
        assert!(
            !text.contains("marker-42") && !text.contains("TOKEN"),
            "no line holds a marker or the secret word: {text}"
        );
    }

    /// Wait until the count of synchronous children of a peer reaches a
    /// value, with a bound of ten seconds.
    ///
    /// The answer is the last count.
    async fn wait_sync_count(service: &TerminalService, peer: &DeviceId, count: usize) -> usize {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let now = service.processes().sync_children_of(&peer.full());
            if now == count || Instant::now() >= deadline {
                return now;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The grant count follows the life of a child, not the relay of its
    /// messages.
    ///
    /// A real holder runs in this process with the session `load`. A peer
    /// starts a synchronous child in `load` and then reads nothing. The
    /// child prints 60 lines, one each 20 ms, and ends with 4. The relay
    /// fills the outbound queue of the stream and waits. It thus does not
    /// read `exec_exit`. The count of the peer reads 1 while the child
    /// runs. It reads 0 once the holder reports the end. The queue then
    /// holds a full load of bodies and no `exec_exit`. The Controller then
    /// reads on and gets the exit code 4.
    ///
    /// Falsification: let the feed keep the row of a child at its end (the
    /// `child_removed` arm of `run_feed`). Let the relay remove the row at
    /// `exec_exit`. The count then stays 1 while the relay waits, and the
    /// wait for 0 goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn grant_count_follows_the_holder_not_the_relay() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (stop_tx, holder) = run_holder(&data_dir).await;
        new_load_session(&data_dir, tmp.path()).await;
        let service = Arc::new(TerminalService::new(
            Arc::new(ProcessRegistry::new()),
            data_dir.clone(),
        ));
        let peer = DeviceId::from_spki(&[23u8; 91]);
        let (handle, mut controller) = stream(1);
        service.serve(handle, peer.clone(), "peer".to_string());
        let command = "for i in $(seq 1 60); do echo line-$i; sleep 0.02; done; exit 4";
        controller
            .events
            .send(StreamEvent::Data(body(&SessionMsg::ExecStart {
                session: Some("load".to_string()),
                run_async: false,
                words: vec![command.to_string()],
                cwd: None,
                controller: None,
            })))
            .await
            .expect("the request must reach the relay");

        assert_eq!(
            wait_sync_count(&service, &peer, 1).await,
            1,
            "the running child counts"
        );
        assert_eq!(
            wait_sync_count(&service, &peer, 0).await,
            0,
            "the end that the holder reports ends the count"
        );
        // A receive frees room, and the relay goes on. The check of the
        // full queue thus comes before the first receive.
        assert_eq!(
            controller.data.len(),
            crate::STREAM_OUTBOUND_DEPTH,
            "the relay waits on a full queue"
        );
        let mut queued = Vec::new();
        for _ in 0..crate::STREAM_OUTBOUND_DEPTH {
            let body = controller.data.try_recv().expect("the queue holds a body");
            queued.push(session_msg::decode(&body).expect("the body must decode"));
        }
        assert!(
            !queued
                .iter()
                .any(|message| matches!(message, SessionMsg::ExecExit { .. })),
            "the relay did not read the exit yet: {queued:?}"
        );
        let rest = drain_to_end(&mut controller).await;
        assert!(
            rest.iter().any(|message| matches!(
                message,
                SessionMsg::ExecExit {
                    code: Some(4),
                    signal: None
                }
            )),
            "the Controller reads the exit at last: {rest:?}"
        );
        stop_holder(stop_tx, holder).await;
    }

    /// Start one exec child through the relay and read its start.
    ///
    /// `session` of `None` asks for an ephemeral session. The answer is
    /// the child ID and the stream. The rest of the stream stays unread.
    async fn exec_in(
        service: &Arc<TerminalService>,
        peer: &DeviceId,
        session: Option<&str>,
        run_async: bool,
        command: &str,
    ) -> (String, FakeSession) {
        let (handle, mut controller) = stream(1);
        service.serve(handle, peer.clone(), "peer".to_string());
        controller
            .events
            .send(StreamEvent::Data(body(&SessionMsg::ExecStart {
                session: session.map(str::to_string),
                run_async,
                words: vec![command.to_string()],
                cwd: None,
                controller: None,
            })))
            .await
            .expect("the request must reach the relay");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let body = tokio::time::timeout(left, controller.data.recv())
                .await
                .expect("the child must start")
                .expect("the stream must stay open until the start");
            match session_msg::decode(&body) {
                Ok(SessionMsg::ExecStarted { id, .. } | SessionMsg::ExecQueued { id, .. }) => {
                    return (id, controller);
                }
                other => assert!(
                    matches!(other, Ok(SessionMsg::ExecOutput { .. })),
                    "{other:?}"
                ),
            }
        }
    }

    /// Read the list of one watch feed of the holder, and close the feed.
    ///
    /// The feed confirms nothing, so every end record stays. No feed of a
    /// Service may run at the call: a new watch waits for it.
    async fn holder_children(data_dir: &Path) -> Vec<ChildSummary> {
        let mut watch = connect(data_dir).await.expect("the holder must answer");
        watch
            .send(&SessionMsg::Watch {})
            .await
            .expect("the watch must go out");
        let mut children = Vec::new();
        loop {
            let part = tokio::time::timeout(Duration::from_secs(10), watch.recv())
                .await
                .expect("the list must come")
                .expect("the list must decode");
            let more = match part {
                SessionMsg::Sessions {
                    children: part,
                    more,
                    ..
                }
                | SessionMsg::SessionsMore {
                    children: part,
                    more,
                    ..
                } => {
                    children.extend(part);
                    more
                }
                other => panic!("the list must come first: {other:?}"),
            };
            if !more {
                return children;
            }
        }
    }

    /// Wait until the holder keeps the end record of one child, and give
    /// its end.
    async fn wait_record(data_dir: &Path, id: &str) -> ChildEnd {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let end = holder_children(data_dir)
                .await
                .into_iter()
                .find(|child| child.id == id)
                .and_then(|child| child.end);
            if let Some(end) = end {
                return end;
            }
            assert!(Instant::now() < deadline, "the child {id} must end");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Capture the debug log of one test in memory.
    fn capture_log() -> (LogSink, tracing::subscriber::DefaultGuard) {
        let sink = LogSink::default();
        let writer = sink.clone();
        let guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::new("debug"))
                .with_writer(move || writer.clone())
                .with_target(false)
                .with_ansi(false)
                .finish(),
        );
        (sink, guard)
    }

    impl LogSink {
        /// The lines of one kind of one child.
        fn lines_of(&self, word: &str, id: &str) -> Vec<String> {
            String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner))
                .lines()
                .filter(|line| line.contains(word) && line.contains(&format!("process={id}")))
                .map(ToString::to_string)
                .collect()
        }

        /// The whole captured log.
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner))
                .into_owned()
        }

        /// Check the lines of each child: one start line, and one end line
        /// with the peer and the real end. No end line lacks a status.
        fn check_ends(&self, peer: &DeviceId, children: &[(&String, &str)]) {
            let text = self.text();
            for (id, status) in children {
                assert_eq!(
                    self.lines_of("exec start", id).len(),
                    1,
                    "one start line of {id}: {text}"
                );
                let ends = self.lines_of("exec end", id);
                assert_eq!(ends.len(), 1, "one end line of {id}: {text}");
                assert!(ends[0].contains(status), "the end of {id}: {}", ends[0]);
                assert!(ends[0].contains(&peer.short()), "the peer: {}", ends[0]);
            }
            assert!(
                !text.contains("status=none"),
                "no end line lacks a status: {text}"
            );
        }
    }

    /// Each exec child gets one end line with its real end across a break
    /// of the holder feed.
    ///
    /// A real holder runs in this process with the session `load`. Six
    /// children run, each with one break of the feed:
    ///
    /// 1. No feed runs before a synchronous child. It ends with 3.
    /// 2. No feed runs before an asynchronous child. It ends with 4.
    /// 3. No feed runs before an ephemeral child. It ends with 8.
    /// 4. The feed breaks during a synchronous child. It then ends with 5.
    /// 5. The feed breaks during an asynchronous child. It then ends with 6.
    /// 6. The feed breaks during an ephemeral child. SIGTERM then ends it.
    ///
    /// The holder keeps each end while no feed runs. A new feed runs after
    /// each case. Each child then has one start line and one end line with
    /// its real end. No end line lacks a status.
    ///
    /// Falsification: let `SessionTable::watch` leave the end records out
    /// of the list. The holder then shows no end of the first child, and
    /// the wait for it goes RED. Let `end_listed` write no line. The
    /// children then get no end line, and the count of the end lines goes
    /// RED.
    #[tokio::test]
    async fn each_exec_child_gets_one_real_end_line_across_a_feed_break() {
        let (sink, _guard) = capture_log();
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (stop_tx, holder) = run_holder(&data_dir).await;
        new_load_session(&data_dir, tmp.path()).await;
        let service = Arc::new(TerminalService::new(
            Arc::new(ProcessRegistry::new()),
            data_dir.clone(),
        ));
        let mirror = Arc::clone(&service.mirror);
        let peer = DeviceId::from_spki(&[29u8; 91]);
        let gate = |name: &str| tmp.path().join(name);
        let wait_gate = |name: &str| {
            format!(
                "while [ ! -e {} ]; do sleep 0.02; done",
                gate(name).display()
            )
        };
        let in_ten = || Instant::now() + Duration::from_secs(10);
        let load = Some("load");

        // 1, 2, and 3: no feed runs from the start.
        mirror.refuse_feeds(true);
        let (sync_before, mut controller) = exec_in(&service, &peer, load, false, "exit 3").await;
        drain_to_end(&mut controller).await;
        let (async_before, mut controller) = exec_in(&service, &peer, load, true, "exit 4").await;
        drain_to_end(&mut controller).await;
        let (ephemeral_before, mut controller) =
            exec_in(&service, &peer, None, false, "exit 8").await;
        drain_to_end(&mut controller).await;
        for (id, end) in [
            (&sync_before, ChildEnd::Code(3)),
            (&async_before, ChildEnd::Code(4)),
            (&ephemeral_before, ChildEnd::Code(8)),
        ] {
            assert_eq!(
                wait_record(&data_dir, id).await,
                end,
                "the holder keeps {id}"
            );
        }
        mirror.refuse_feeds(false);
        assert!(mirror.ensure().await, "a new feed runs");

        // 4, 5, and 6: the feed breaks during the run.
        let mut during = Vec::new();
        for (index, (session, run_async, last)) in [
            (load, false, "exit 5"),
            (load, true, "exit 6"),
            (None, false, "kill -TERM $$"),
        ]
        .into_iter()
        .enumerate()
        {
            let name = format!("gate{index}");
            let command = format!("{}; {last}", wait_gate(&name));
            let (id, mut controller) = exec_in(&service, &peer, session, run_async, &command).await;
            assert!(
                service.processes().wait_mirror(&id, true, in_ten()).await,
                "the feed shows the child"
            );
            mirror.refuse_feeds(true);
            mirror.cut_feed().await;
            std::fs::write(gate(&name), b"").expect("the gate must open");
            drain_to_end(&mut controller).await;
            wait_record(&data_dir, &id).await;
            mirror.refuse_feeds(false);
            assert!(mirror.ensure().await, "a new feed runs");
            during.push(id);
        }
        // The last feed wrote its lines before its report.
        stop_holder(stop_tx, holder).await;

        sink.check_ends(
            &peer,
            &[
                (&sync_before, "status=code 3"),
                (&async_before, "status=code 4"),
                (&ephemeral_before, "status=code 8"),
                (&during[0], "status=code 5"),
                (&during[1], "status=code 6"),
                (&during[2], "status=signal 15"),
            ],
        );
    }

    /// A restart of the Service writes each end line once, with the real
    /// end.
    ///
    /// A real holder runs in this process with the session `load`. Service
    /// A starts two asynchronous children, and each waits for a gate. A
    /// then ends. Child Y ends while no Service runs. Service B starts, and
    /// its first list holds child X as running and the end of Y. B writes
    /// the end line of Y. X then ends, and B writes its end line. Each
    /// child has one end line with its code and the peer.
    ///
    /// Falsification: let `end_listed` write no line. Y then has no end
    /// line, and its count goes RED. Let `SessionTable::watch` leave the
    /// running children out of the list. The mirror of B then lacks X, and
    /// that assertion goes RED.
    #[tokio::test]
    async fn a_service_restart_writes_each_end_line_once() {
        let (sink, _guard) = capture_log();
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (stop_tx, holder) = run_holder(&data_dir).await;
        new_load_session(&data_dir, tmp.path()).await;
        let peer = DeviceId::from_spki(&[31u8; 91]);
        let gate = |name: &str| tmp.path().join(name);
        let wait_gate = |name: &str, code: u8| {
            format!(
                "while [ ! -e {} ]; do sleep 0.02; done; exit {code}",
                gate(name).display()
            )
        };
        let in_ten = || Instant::now() + Duration::from_secs(10);

        let first = Arc::new(TerminalService::new(
            Arc::new(ProcessRegistry::new()),
            data_dir.clone(),
        ));
        let (x, mut controller) =
            exec_in(&first, &peer, Some("load"), true, &wait_gate("x", 6)).await;
        drain_to_end(&mut controller).await;
        let (y, mut controller) =
            exec_in(&first, &peer, Some("load"), true, &wait_gate("y", 7)).await;
        drain_to_end(&mut controller).await;
        assert!(
            first.processes().wait_mirror(&y, true, in_ten()).await,
            "the feed shows the children"
        );
        first.mirror.refuse_feeds(true);
        first.mirror.cut_feed().await;
        drop(first);

        std::fs::write(gate("y"), b"").expect("the gate must open");
        assert_eq!(wait_record(&data_dir, &y).await, ChildEnd::Code(7));

        let second = Arc::new(TerminalService::new(
            Arc::new(ProcessRegistry::new()),
            data_dir.clone(),
        ));
        second.refresh_mirror().await;
        assert!(
            second.processes().mirror_get(&x).is_some(),
            "the list holds the running child"
        );
        std::fs::write(gate("x"), b"").expect("the gate must open");
        assert!(
            second.processes().wait_mirror(&x, false, in_ten()).await,
            "the feed names the end"
        );
        stop_holder(stop_tx, holder).await;

        sink.check_ends(&peer, &[(&x, "status=code 6"), (&y, "status=code 7")]);
    }

    /// A Controller cannot confirm the end of a child.
    ///
    /// A real holder runs in this process with the session `load`, and the
    /// Service runs no feed. An asynchronous child ends with 7, and the
    /// holder keeps its end. A hostile Controller sends `child_end_seen` of
    /// that child as its first message. The Session closes with a protocol
    /// violation, and no answer comes. It then starts a synchronous child
    /// and sends `child_end_seen` during that exec. The Session closes
    /// again, and the holder ends the child with SIGTERM. The holder still
    /// keeps both ends. A feed then starts, and each child gets one end
    /// line with its real end.
    ///
    /// Falsification: let `is_request` take `child_end_seen`. The first
    /// message then gets no violation, and its assertion goes RED. Let
    /// `Flow::admits` take `child_end_seen` during an exec. The second
    /// violation assertion goes RED.
    #[tokio::test]
    async fn a_controller_cannot_confirm_an_end() {
        let (sink, _guard) = capture_log();
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (stop_tx, holder) = run_holder(&data_dir).await;
        new_load_session(&data_dir, tmp.path()).await;
        let service = Arc::new(TerminalService::new(
            Arc::new(ProcessRegistry::new()),
            data_dir.clone(),
        ));
        service.mirror.refuse_feeds(true);
        let peer = DeviceId::from_spki(&[37u8; 91]);
        let (ended, mut controller) = exec_in(&service, &peer, Some("load"), true, "exit 7").await;
        drain_to_end(&mut controller).await;
        assert_eq!(wait_record(&data_dir, &ended).await, ChildEnd::Code(7));
        let seen = body(&SessionMsg::ChildEndSeen { id: ended.clone() });
        let wait_violation = |session: &FakeSession| {
            let violations = Arc::clone(&session.violations);
            async move {
                let deadline = Instant::now() + Duration::from_secs(10);
                while violations.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                violations.load(Ordering::SeqCst)
            }
        };

        let (handle, mut hostile) = stream(3);
        service.serve(handle, peer.clone(), "peer".to_string());
        hostile
            .events
            .send(StreamEvent::Data(seen.clone()))
            .await
            .expect("the message must reach the relay");
        assert_eq!(
            wait_violation(&hostile).await,
            1,
            "a confirmation as the first message breaks the protocol"
        );
        let quiet = tokio::time::timeout(Duration::from_millis(300), hostile.data.recv()).await;
        assert!(
            matches!(quiet, Err(_) | Ok(None)),
            "no answer reaches the Controller: {quiet:?}"
        );

        let (running, hostile) =
            exec_in(&service, &peer, Some("load"), false, "exec sleep 30").await;
        hostile
            .events
            .send(StreamEvent::Data(seen))
            .await
            .expect("the message must reach the relay");
        assert_eq!(
            wait_violation(&hostile).await,
            1,
            "a confirmation during an exec breaks the protocol"
        );
        assert_eq!(
            wait_record(&data_dir, &running).await,
            ChildEnd::Signal(libc::SIGTERM),
            "the end of the Session ends the child"
        );
        assert_eq!(
            wait_record(&data_dir, &ended).await,
            ChildEnd::Code(7),
            "the holder still keeps the first end"
        );

        service.mirror.refuse_feeds(false);
        assert!(service.mirror.ensure().await, "a feed runs");
        stop_holder(stop_tx, holder).await;
        sink.check_ends(
            &peer,
            &[(&ended, "status=code 7"), (&running, "status=signal 15")],
        );
    }

    /// Read the bodies of a stream until its end, with a bound.
    ///
    /// The answer holds every message that came. A stream that stays
    /// open past ten seconds fails the test.
    async fn drain_to_end(session: &mut FakeSession) -> Vec<SessionMsg> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut messages = Vec::new();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(left, session.data.recv()).await {
                Ok(Some(body)) => {
                    if let Ok(message) = session_msg::decode(&body) {
                        messages.push(message);
                    }
                }
                Ok(None) => return messages,
                Err(_) => panic!("the stream must end: {messages:?}"),
            }
        }
    }

    /// Run a real holder in this process and wait for its socket.
    ///
    /// The answer is the stop signal and the task of the holder.
    async fn run_holder(
        data_dir: &Path,
    ) -> (
        oneshot::Sender<()>,
        tokio::task::JoinHandle<Result<(), HolderError>>,
    ) {
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let holder_dir = data_dir.to_path_buf();
        let holder = tokio::spawn(async move {
            lptr_cap_terminal::holder::serve_until(&holder_dir, async {
                let _ = stop_rx.await;
            })
            .await
        });
        let socket = lptr_cap_terminal::holder::socket::socket_path(data_dir);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !socket.exists() {
            assert!(Instant::now() < deadline, "the holder must bind its socket");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        (stop_tx, holder)
    }

    /// Start the session `load` of `/bin/sh` without an attach.
    async fn new_load_session(data_dir: &Path, cwd: &Path) {
        let mut setup = connect(data_dir).await.expect("the holder must answer");
        setup
            .send(&SessionMsg::SessionNew {
                name: Some("load".to_string()),
                cwd: Some(cwd.display().to_string()),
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
    }

    /// Stop a holder of [`run_holder`] and wait for its end.
    async fn stop_holder(
        stop_tx: oneshot::Sender<()>,
        holder: tokio::task::JoinHandle<Result<(), HolderError>>,
    ) {
        let _ = stop_tx.send(());
        tokio::time::timeout(Duration::from_secs(10), holder)
            .await
            .expect("the holder must stop")
            .expect("the holder task must end")
            .expect("the holder must end in order");
    }

    /// Send keys of [`MAX_DATA_BYTES`] bytes until a write to the holder
    /// waits.
    ///
    /// Each body gives its credit back after its write to the holder. A
    /// body whose credit does not come back within 500 ms waits in the
    /// write. The answer is the keys that the Controller sent and the
    /// time at which the waiting body went out. The keys follow the
    /// letters `a` to `z` in turn, so a lost or moved byte shows.
    async fn send_until_a_write_waits(controller: &FakeSession) -> (Vec<u8>, Instant) {
        let mut sent = Vec::new();
        for _ in 0..256 {
            let data = paste_part(sent.len());
            let before = controller.granted.load(Ordering::SeqCst);
            let started = Instant::now();
            controller
                .events
                .send(StreamEvent::Data(body(&SessionMsg::Input {
                    pane: 1,
                    data: data.clone(),
                })))
                .await
                .expect("the keys must reach the relay");
            sent.extend_from_slice(&data);
            let deadline = started + Duration::from_millis(500);
            while controller.granted.load(Ordering::SeqCst) == before && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            if controller.granted.load(Ordering::SeqCst) == before {
                return (sent, started);
            }
        }
        panic!("a write to the holder must wait");
    }

    /// The keys of one input message that follow `offset` bytes of a
    /// paste.
    fn paste_part(offset: usize) -> Vec<u8> {
        (offset..offset + MAX_DATA_BYTES)
            .map(|index| b'a' + u8::try_from(index % 26).unwrap_or(0))
            .collect()
    }

    /// A paste waits for a pane that reads its keys late, with no time
    /// bound.
    ///
    /// A real holder runs in this process. The shell puts the pty in raw
    /// mode and reads no keys until a gate file exists. The Controller
    /// attaches and sends keys until a write to the holder waits. It then
    /// sends four more bodies inside its credit, so they wait in the relay.
    /// The test opens the gate 11 seconds after the waiting write started.
    /// That is longer than the earlier write bound of 10 seconds. No error
    /// comes in that time, and the stream stays open. The shell then
    /// copies each key into a file. The file holds every byte of the
    /// paste, in order. The attach stays: a detach then gives `detached`,
    /// and no protocol violation comes.
    ///
    /// The test takes about 12 seconds.
    ///
    /// Falsification: give each write to the holder a bound of 10 seconds
    /// again. The relay then sends `holder_lost` before the gate opens, and
    /// the assertion of no error goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn paste_waits_for_a_late_reader() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let gate = tmp.path().join("gate");
        let copy = tmp.path().join("copy");
        let (stop_tx, holder) = run_holder(&data_dir).await;
        new_load_session(&data_dir, tmp.path()).await;
        let service = Arc::new(TerminalService::new(
            Arc::new(ProcessRegistry::new()),
            data_dir.clone(),
        ));
        let (handle, mut controller) = stream(1);
        service.serve(handle, DeviceId::from_spki(&[7u8; 91]), "late".to_string());
        controller
            .events
            .send(StreamEvent::Data(attach()))
            .await
            .expect("the request must reach the relay");
        wait_for(&mut controller, "snapshot").await;
        let late = format!(
            "stty raw -echo; printf 'late-%d' $((6*7)); \
             while [ ! -e '{}' ]; do sleep 0.1; done; exec cat > '{}'\r",
            gate.display(),
            copy.display()
        );
        controller
            .events
            .send(StreamEvent::Data(body(&SessionMsg::Input {
                pane: 1,
                data: late.into_bytes(),
            })))
            .await
            .expect("the keys must reach the relay");
        wait_for_output(&mut controller, "late-42").await;

        let (mut paste, waiting) = send_until_a_write_waits(&controller).await;
        for _ in 0..4 {
            let data = paste_part(paste.len());
            controller
                .events
                .send(StreamEvent::Data(body(&SessionMsg::Input {
                    pane: 1,
                    data: data.clone(),
                })))
                .await
                .expect("the keys must reach the relay");
            paste.extend_from_slice(&data);
        }

        // The pane reads nothing for longer than the earlier bound. Every
        // body of the relay in that time is checked, and its credit goes
        // back.
        let open_at = waiting + Duration::from_secs(11);
        while let Ok(item) = tokio::time::timeout_at(open_at, controller.data.recv()).await {
            let body = item.expect("the stream must stay open while the paste waits");
            let charge = data_charge(body.len());
            let _ = controller.events.send(StreamEvent::Credit(charge)).await;
            if let Ok(SessionMsg::Error { code, .. }) = session_msg::decode(&body) {
                panic!("no error while the paste waits, got {code}");
            }
        }
        std::fs::write(&gate, b"").expect("the gate must open");

        let deadline = Instant::now() + Duration::from_secs(20);
        let copied = loop {
            let copied = std::fs::read(&copy).unwrap_or_default();
            if copied.len() >= paste.len() || Instant::now() >= deadline {
                break copied;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(copied.len(), paste.len(), "every byte reaches the pane");
        let moved = copied
            .iter()
            .zip(&paste)
            .position(|(got, sent)| got != sent);
        assert_eq!(moved, None, "the bytes reach the pane in order");

        controller
            .events
            .send(StreamEvent::Data(body(&SessionMsg::Detach {})))
            .await
            .expect("the detach must reach the relay");
        wait_for(&mut controller, "detached").await;
        assert_eq!(controller.violations.load(Ordering::SeqCst), 0);
        stop_holder(stop_tx, holder).await;
    }

    /// A holder of the test that answers one attach and then reads
    /// nothing.
    ///
    /// The task binds the holder socket of the data directory and takes
    /// one connection. A `watch` of the mirror closes at once, and the
    /// next connection counts. It runs the `hello` exchange, reads the
    /// request, and answers `attached`. It then sends `outputs` output messages of
    /// [`MAX_DATA_BYTES`] bytes and reads no byte. The receiver fires when
    /// the relay closes the connection. An abort of the task closes the
    /// connection, as the death of the holder process does.
    fn silent_holder(
        data_dir: &Path,
        outputs: usize,
    ) -> (tokio::task::JoinHandle<()>, oneshot::Receiver<()>) {
        use lptr_cap_terminal::holder::socket;
        socket::ensure_data_dir(data_dir).expect("the data directory must exist");
        let listener = tokio::net::UnixListener::bind(socket::socket_path(data_dir))
            .expect("the socket must bind");
        // A connect reaches only a holder that holds the lock.
        let lock = socket::take_lock(data_dir)
            .expect("the lock must open")
            .expect("no other holder runs");
        let (closed_tx, closed_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _lock = lock;
            // The relay brings the mirror up to date before an attach. The
            // holder of the test closes that feed at once. The mirror then
            // reads no holder, and the relay connection follows.
            let mut connection = loop {
                let (mut connection, _) = listener.accept().await.expect("the relay must connect");
                socket::exchange_hello(&mut connection, socket::HOLDER_PROTOCOL)
                    .await
                    .expect("the hello must pass");
                let request = socket::read_msg(&mut connection)
                    .await
                    .expect("the request must come");
                if !matches!(request, SessionMsg::Watch {}) {
                    break connection;
                }
            };
            let attached = SessionMsg::Attached {
                session: "abcd1234".to_string(),
                name: "load".to_string(),
                pane: 1,
                client: 1,
            };
            socket::write_msg(&mut connection, &attached)
                .await
                .expect("the answer must go out");
            let output = SessionMsg::Output {
                pane: 1,
                data: vec![b'o'; MAX_DATA_BYTES],
            };
            for _ in 0..outputs {
                socket::write_msg(&mut connection, &output)
                    .await
                    .expect("the output must go out");
            }
            socket::peer_closed(&connection).await;
            let _ = closed_tx.send(());
        });
        (task, closed_rx)
    }

    /// The end of the holder connection gives `holder_lost` while a write
    /// waits and the reader has no credit.
    ///
    /// A holder of the test answers the attach and sends 40 output
    /// messages of 32 768 bytes. The Controller reads them and gives no
    /// credit back. The reader of the relay thus stops within its window
    /// of 1 MiB. The holder reads no keys. The Controller sends keys until a
    /// write to the holder waits. The holder then ends its connection, as
    /// a holder process that dies does. Only the write can see that end.
    /// Within one second the Controller gets `holder_lost`, and the stream
    /// ends.
    ///
    /// Falsification: let `write_holder` wait forever after a failed write
    /// in place of its end. The relay then never sees the end, and the
    /// one-second assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn holder_end_during_a_waiting_write() {
        const OUTPUTS: usize = 40;
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (fake, _closed) = silent_holder(&data_dir, OUTPUTS);
        let service = Arc::new(TerminalService::new(
            Arc::new(ProcessRegistry::new()),
            data_dir.clone(),
        ));
        let (handle, mut controller) = stream(1);
        service.serve(handle, DeviceId::from_spki(&[7u8; 91]), "held".to_string());
        controller
            .events
            .send(StreamEvent::Data(attach()))
            .await
            .expect("the request must reach the relay");

        // The Controller reads each body and gives no credit back.
        let mut outputs = 0usize;
        let mut attached = false;
        while let Ok(item) =
            tokio::time::timeout(Duration::from_millis(500), controller.data.recv()).await
        {
            let body = item.expect("the stream must stay open");
            match session_msg::decode(&body).expect("each body must decode") {
                SessionMsg::Attached { .. } => attached = true,
                SessionMsg::Output { .. } => outputs += 1,
                other => panic!("an unexpected message: {other:?}"),
            }
        }
        assert!(attached, "the attach must pass");
        assert!(
            outputs > 20 && outputs < OUTPUTS,
            "the reader stops within its window: {outputs} outputs"
        );

        send_until_a_write_waits(&controller).await;
        fake.abort();
        let ended = Instant::now();
        let error = tokio::time::timeout(Duration::from_secs(1), controller.data.recv())
            .await
            .expect("an answer must come within one second")
            .expect("the error must come before the end of the stream");
        assert!(
            matches!(
                session_msg::decode(&error),
                Ok(SessionMsg::Error { ref code, .. }) if code == ERR_HOLDER_LOST
            ),
            "the Controller gets holder_lost"
        );
        let left = Duration::from_secs(1).saturating_sub(ended.elapsed());
        let end = tokio::time::timeout(left, controller.data.recv())
            .await
            .expect("the stream must end within one second");
        assert!(end.is_none(), "no message after holder_lost: {end:?}");
        assert_eq!(controller.violations.load(Ordering::SeqCst), 0);
    }

    /// A Controller over its credit breaks the protocol, also while a
    /// write to the holder waits.
    ///
    /// A holder of the test answers the attach and then reads nothing.
    /// The Controller sends keys until a write to the holder waits. The
    /// writer then holds that body, and each later body waits in the
    /// channel of the writer. The Controller then sends small bodies that
    /// its credit does not cover. The channel takes the bodies of one
    /// window: one less than [`STREAM_INBOUND_DEPTH`] gives no violation.
    /// Two more give one violation. The relay then ends, and the holder of
    /// the test reads the end of its connection within one second.
    ///
    /// Falsification: let the relay drop a body that finds the channel
    /// full, with no violation. The violation assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn controller_over_its_credit_is_refused() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (_fake, closed) = silent_holder(&data_dir, 0);
        let service = Arc::new(TerminalService::new(
            Arc::new(ProcessRegistry::new()),
            data_dir.clone(),
        ));
        let (handle, mut controller) = stream(1);
        service.serve(handle, DeviceId::from_spki(&[7u8; 91]), "flood".to_string());
        controller
            .events
            .send(StreamEvent::Data(attach()))
            .await
            .expect("the request must reach the relay");
        wait_for(&mut controller, "attached").await;
        send_until_a_write_waits(&controller).await;

        let key = body(&SessionMsg::Input {
            pane: 1,
            data: b"k".to_vec(),
        });
        let send_keys = |count: usize| {
            let events = controller.events.clone();
            let key = key.clone();
            async move {
                for _ in 0..count {
                    // A relay that ended takes no more events.
                    if events.send(StreamEvent::Data(key.clone())).await.is_err() {
                        return;
                    }
                }
                // The relay took every event when the channel is empty.
                let deadline = Instant::now() + Duration::from_secs(5);
                while !events.is_closed()
                    && events.capacity() < events.max_capacity()
                    && Instant::now() < deadline
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        };
        send_keys(STREAM_INBOUND_DEPTH - 1).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            controller.violations.load(Ordering::SeqCst),
            0,
            "the channel takes the bodies of one window"
        );
        send_keys(2).await;
        let deadline = Instant::now() + Duration::from_secs(1);
        while controller.violations.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            controller.violations.load(Ordering::SeqCst),
            1,
            "a body past the window breaks the protocol"
        );
        tokio::time::timeout(Duration::from_secs(1), closed)
            .await
            .expect("the relay must close the holder connection")
            .expect("the holder of the test must see the close");
    }

    /// Read the bodies of a stream until a message of one kind, with a
    /// bound, and return that message. The credit of each body goes back.
    async fn read_until(session: &mut FakeSession, kind: &str) -> SessionMsg {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let body = tokio::time::timeout(left, session.data.recv())
                .await
                .unwrap_or_else(|_| panic!("a {kind} message must come"))
                .expect("the stream must stay open");
            let charge = data_charge(body.len());
            let _ = session.events.send(StreamEvent::Credit(charge)).await;
            if let Ok(message) = session_msg::decode(&body)
                && message.kind() == kind
            {
                return message;
            }
        }
    }

    /// A Controller cannot forge its identity, and cannot open the feed of
    /// the registry mirror.
    ///
    /// A real holder runs in this process with one session. Controller P
    /// attaches as a control client and names another Point in the
    /// `controller` field. Controller Q shows the session: the client carries
    /// the Device ID, the short ID, and the trust name of P. Q then sends
    /// `watch` as its first message. That is no request, so the Session
    /// closes with a protocol violation. No list comes. Q starts an
    /// asynchronous child in the session. Q then opens a new stream with
    /// `child_stop` of that ID as its first message. That is no request
    /// either: the Session closes, no answer comes, and the child runs on.
    /// Q may stop the
    /// session of another Controller, since a session belongs to the Target.
    /// The stop hangs the pty up. The shell then ends by SIGHUP. Under
    /// load the signal can come late, and the shell exits on its own at
    /// the end of its input. P gets the end of the session with the
    /// reason `stopped`.
    ///
    /// Falsification: let the relay pass the `controller` field of the
    /// Controller through. The show then names the forged Point, and the
    /// identity assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_controller_cannot_forge_or_watch() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (stop_tx, holder) = run_holder(&data_dir).await;
        new_load_session(&data_dir, tmp.path()).await;
        let service = Arc::new(TerminalService::new(
            Arc::new(ProcessRegistry::new()),
            data_dir.clone(),
        ));
        let real = DeviceId::from_spki(&[7u8; 91]);
        let other = DeviceId::from_spki(&[9u8; 91]);
        let forged = ControllerInfo {
            id: other.full(),
            short_id: other.short(),
            name: "forged".to_string(),
        };

        let (handle, mut attached) = stream(1);
        service.serve(handle, real.clone(), "real".to_string());
        let attach = SessionMsg::SessionAttach {
            session: "load".to_string(),
            cols: None,
            rows: None,
            control: true,
            controller: Some(forged.clone()),
            rejoin: None,
        };
        attached
            .events
            .send(StreamEvent::Data(body(&attach)))
            .await
            .expect("the request must reach the relay");
        wait_for(&mut attached, "attached").await;

        let (handle, mut showing) = stream(3);
        service.serve(handle, other.clone(), "other".to_string());
        let show = SessionMsg::SessionShow {
            session: "load".to_string(),
            controller: Some(forged.clone()),
        };
        showing
            .events
            .send(StreamEvent::Data(body(&show)))
            .await
            .expect("the request must reach the relay");
        let SessionMsg::SessionInfo { clients, .. } =
            read_until(&mut showing, "session_info").await
        else {
            panic!("the show must answer");
        };
        assert_eq!(clients.len(), 1, "one client is attached");
        assert_eq!(
            clients[0].controller,
            ControllerInfo {
                id: real.full(),
                short_id: real.short(),
                name: "real".to_string(),
            },
            "the holder names the authenticated peer"
        );
        assert_eq!(
            clients[0].kind,
            lptr_cap_terminal::session_msg::ClientKind::Control
        );

        let (handle, mut watching) = stream(5);
        service.serve(handle, other.clone(), "other".to_string());
        watching
            .events
            .send(StreamEvent::Data(body(&SessionMsg::Watch {})))
            .await
            .expect("the message must reach the relay");
        let deadline = Instant::now() + Duration::from_secs(10);
        while watching.violations.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            watching.violations.load(Ordering::SeqCst),
            1,
            "a watch from a Controller breaks the protocol"
        );
        let quiet = tokio::time::timeout(Duration::from_millis(300), watching.data.recv()).await;
        assert!(
            matches!(quiet, Err(_) | Ok(None)),
            "no list reaches the Controller: {quiet:?}"
        );

        let (handle, mut queuing) = stream(9);
        service.serve(handle, other.clone(), "other".to_string());
        let start = SessionMsg::ExecStart {
            session: Some("load".to_string()),
            run_async: true,
            words: vec!["exec sleep 30".to_string()],
            cwd: None,
            controller: None,
        };
        queuing
            .events
            .send(StreamEvent::Data(body(&start)))
            .await
            .expect("the request must reach the relay");
        let SessionMsg::ExecQueued { id: child, .. } =
            read_until(&mut queuing, "exec_queued").await
        else {
            panic!("the child must be queued");
        };
        let (handle, mut stopping_child) = stream(11);
        service.serve(handle, other.clone(), "other".to_string());
        stopping_child
            .events
            .send(StreamEvent::Data(body(&SessionMsg::ChildStop {
                id: child.clone(),
            })))
            .await
            .expect("the message must reach the relay");
        let deadline = Instant::now() + Duration::from_secs(10);
        while stopping_child.violations.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            stopping_child.violations.load(Ordering::SeqCst),
            1,
            "a child stop from a Controller breaks the protocol"
        );
        let quiet =
            tokio::time::timeout(Duration::from_millis(300), stopping_child.data.recv()).await;
        assert!(
            matches!(quiet, Err(_) | Ok(None)),
            "no answer reaches the Controller: {quiet:?}"
        );
        let (handle, mut showing_child) = stream(13);
        service.serve(handle, other.clone(), "other".to_string());
        showing_child
            .events
            .send(StreamEvent::Data(body(&show)))
            .await
            .expect("the request must reach the relay");
        let SessionMsg::SessionInfo { children, .. } =
            read_until(&mut showing_child, "session_info").await
        else {
            panic!("the show must answer");
        };
        assert!(
            children
                .iter()
                .any(|shown| shown.id == child && shown.end.is_none()),
            "the child runs on: {children:?}"
        );

        let (handle, mut stopping) = stream(15);
        service.serve(handle, other, "other".to_string());
        let stop = SessionMsg::SessionStop {
            session: "load".to_string(),
            controller: None,
        };
        stopping
            .events
            .send(StreamEvent::Data(body(&stop)))
            .await
            .expect("the request must reach the relay");
        match read_until(&mut stopping, "session_stopped").await {
            SessionMsg::SessionStopped { shell_end, .. } => {
                // The hangup of the pty ends the shell by SIGHUP. Under
                // load the shell can read the end of its input first and
                // exit on its own. Both are the end of a stopped session.
                assert!(
                    matches!(
                        shell_end,
                        ShellEnd::Signal(libc::SIGHUP) | ShellEnd::Code(0)
                    ),
                    "the stop ends the shell: {shell_end:?}"
                );
            }
            other => panic!("the stop must answer: {other:?}"),
        }
        match read_until(&mut attached, "session_exit").await {
            SessionMsg::SessionExit { reason, .. } => {
                assert_eq!(reason, lptr_cap_terminal::holder::REASON_STOPPED);
            }
            other => panic!("the attached client must get the end: {other:?}"),
        }
        stop_holder(stop_tx, holder).await;
    }

    /// Relay one `session_new` without an attach, and read its first answer.
    async fn start_through(
        service: &Arc<TerminalService>,
        stream_id: u32,
        name: &str,
        shell: &Path,
        cwd: &Path,
    ) -> SessionMsg {
        let (handle, mut session) = stream(stream_id);
        service.serve(
            handle,
            DeviceId::from_spki(&[7u8; 91]),
            "controller".to_string(),
        );
        let request = SessionMsg::SessionNew {
            name: Some(name.to_string()),
            cwd: Some(cwd.display().to_string()),
            shell: Some(shell.display().to_string()),
            cols: 80,
            rows: 24,
            attach: false,
            controller: None,
            kind: None,
            agent: None,
            program: None,
        };
        session
            .events
            .send(StreamEvent::Data(body(&request)))
            .await
            .expect("the request must reach the relay");
        let answer = tokio::time::timeout(Duration::from_secs(20), session.data.recv())
            .await
            .expect("the relay must answer")
            .expect("the stream must carry an answer");
        assert_eq!(session.violations.load(Ordering::SeqCst), 0);
        session_msg::decode(&answer).expect("the answer must decode")
    }

    /// The holder stop of the Service gives each outcome of the rule.
    ///
    /// Without a holder the answer reads not running, and no holder
    /// starts. With the session `load`, a stop with neither flag lists it
    /// and stops nothing. So does a dry run. A forced stop lists it,
    /// stops, and returns with the free lock. The holder then ends.
    ///
    /// Falsification: let `stop_holder` skip the wait for the free lock.
    /// The lock assertion after the forced stop can then read a held lock.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stop_holder_gives_each_outcome() {
        use lptr_cap_terminal::holder::socket::lock_held;
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let service = TerminalService::new(Arc::new(ProcessRegistry::new()), data_dir.clone());
        let none = service.stop_holder(false, false).await.expect("an answer");
        assert_eq!(none, lptr_ipc::HolderStopResult::default(), "no holder");
        assert!(
            !lptr_cap_terminal::holder::socket::socket_path(&data_dir).exists(),
            "the stop starts no holder"
        );

        let (stop_tx, holder) = run_holder(&data_dir).await;
        new_load_session(&data_dir, tmp.path()).await;
        let load = |result: &lptr_ipc::HolderStopResult| {
            result
                .sessions
                .iter()
                .map(|session| (session.name.clone(), session.kind.clone()))
                .collect::<Vec<_>>()
        };
        for dry_run in [false, true] {
            let kept = service
                .stop_holder(false, dry_run)
                .await
                .expect("an answer");
            assert!(kept.running && !kept.stopped, "dry run {dry_run}: {kept:?}");
            assert_eq!(load(&kept), [("load".to_string(), "terminal".to_string())]);
        }
        let forced = service.stop_holder(true, false).await.expect("an answer");
        assert!(forced.running && forced.stopped, "{forced:?}");
        assert_eq!(
            load(&forced),
            [("load".to_string(), "terminal".to_string())]
        );
        assert!(
            !lock_held(&data_dir).expect("the lock test runs"),
            "the lock is free"
        );
        tokio::time::timeout(Duration::from_secs(10), holder)
            .await
            .expect("the holder must end")
            .expect("the holder task must end")
            .expect("the holder must end in order");
        drop(stop_tx);
    }

    /// A failed start of the holder leaves no row in the registry of the
    /// Service.
    ///
    /// A real holder runs in this process. The Service relays the start of
    /// session `good` of `/bin/sh`, and the registry holds its row. The
    /// Service then relays the start of session `broken`. Its shell is a
    /// script whose interpreter does not exist. The shell check passes, and
    /// the holder opens the pty. The spawn of the shell then fails, so the
    /// start answers `shell_invalid`. The start of session `late` follows.
    /// The feed of the mirror carries every change in order, and the relay
    /// answers `late` only after its row came. The registry then holds the
    /// rows of `good` and `late` alone, also after a refresh of the mirror.
    ///
    /// Falsification: let `Holder::start_session` put an entry in the table
    /// when the pane fails to start. The holder then announces `broken`,
    /// and the row assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn failed_start_leaves_no_row() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (stop_tx, holder) = run_holder(&data_dir).await;
        let processes = Arc::new(ProcessRegistry::new());
        let service = Arc::new(TerminalService::new(
            Arc::clone(&processes),
            data_dir.clone(),
        ));
        let broken = tmp.path().join("broken-shell");
        std::fs::write(&broken, "#!/nonexistent/interpreter\n")
            .expect("the script must be written");
        std::fs::set_permissions(&broken, std::fs::Permissions::from_mode(0o700))
            .expect("the script must be executable");
        let shell = Path::new("/bin/sh");

        let good = match start_through(&service, 1, "good", shell, tmp.path()).await {
            SessionMsg::SessionStarted { session, .. } => session,
            other => panic!("the start of good must pass: {other:?}"),
        };
        let rows = |processes: &ProcessRegistry| -> Vec<String> {
            processes
                .rows(None)
                .iter()
                .map(|row| row.id().to_string())
                .collect()
        };
        assert_eq!(rows(&processes), [good.as_str()], "the row of good");

        match start_through(&service, 3, "broken", &broken, tmp.path()).await {
            SessionMsg::Error { code, .. } => {
                assert_eq!(code, lptr_cap_terminal::session_msg::ERR_SHELL_INVALID);
            }
            other => panic!("the start of broken must fail: {other:?}"),
        }
        let late = match start_through(&service, 5, "late", shell, tmp.path()).await {
            SessionMsg::SessionStarted { session, .. } => session,
            other => panic!("the start of late must pass: {other:?}"),
        };
        assert_eq!(
            rows(&processes),
            [good.as_str(), late.as_str()],
            "a failed start leaves no row"
        );
        service.refresh_mirror().await;
        assert_eq!(
            rows(&processes),
            [good.as_str(), late.as_str()],
            "the mirror keeps no row of it"
        );
        stop_holder(stop_tx, holder).await;
    }

    /// The number of attached clients of one session, from a list of the
    /// holder.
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

    /// Read the bodies of a stream until the output holds a text, with a
    /// bound. The credit of each body goes back.
    async fn wait_for_output(session: &mut FakeSession, text: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut seen = Vec::new();
        while !String::from_utf8_lossy(&seen).contains(text) {
            let left = deadline.saturating_duration_since(Instant::now());
            let body = tokio::time::timeout(left, session.data.recv())
                .await
                .unwrap_or_else(|_| panic!("the output must show {text}"))
                .expect("the stream must stay open");
            let charge = data_charge(body.len());
            let _ = session.events.send(StreamEvent::Credit(charge)).await;
            if let Ok(SessionMsg::Output { data, .. }) = session_msg::decode(&body) {
                seen.extend_from_slice(&data);
            }
        }
    }

    /// Read the bodies of a stream until a message of one kind, with a
    /// bound. The credit of each body goes back.
    async fn wait_for(session: &mut FakeSession, kind: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let body = tokio::time::timeout(left, session.data.recv())
                .await
                .unwrap_or_else(|_| panic!("a {kind} message must come"))
                .expect("the stream must stay open");
            let charge = data_charge(body.len());
            let _ = session.events.send(StreamEvent::Credit(charge)).await;
            if matches!(session_msg::decode(&body), Ok(message) if message.kind() == kind) {
                return;
            }
        }
    }

    /// One connection of the relay on the scripted holder of
    /// [`relay_holder`].
    struct HolderSide {
        /// The first message of the connection after the `hello` exchange.
        request: SessionMsg,
        /// The connection.
        stream: tokio::net::UnixStream,
    }

    impl HolderSide {
        /// Send one message to the relay.
        async fn send(&mut self, message: &SessionMsg) {
            lptr_cap_terminal::holder::socket::write_msg(&mut self.stream, message)
                .await
                .expect("the holder message must go out");
        }

        /// Read the next message of the relay, with a bound. The answer is
        /// nothing at the end of the connection.
        async fn next(&mut self) -> Option<SessionMsg> {
            tokio::time::timeout(
                Duration::from_secs(10),
                lptr_cap_terminal::holder::socket::read_msg(&mut self.stream),
            )
            .await
            .expect("the relay must write or close")
            .ok()
        }

        /// Read the messages of the relay until the end of the connection.
        /// The answer holds the messages in order.
        async fn read_to_end(&mut self) -> Vec<SessionMsg> {
            let mut messages = Vec::new();
            while let Some(message) = self.next().await {
                messages.push(message);
            }
            messages
        }
    }

    /// Run a scripted holder for the relay on the socket of a data
    /// directory.
    ///
    /// Each connection runs the `hello` exchange and reads its first
    /// message. A `watch` of the mirror closes at once, so the mirror reads
    /// no holder. The test gets each other connection and drives it. An
    /// abort of the task frees the lock, as the end of a holder process
    /// does. The connections that the test holds stay open.
    fn relay_holder(
        data_dir: &Path,
    ) -> (
        tokio::task::JoinHandle<()>,
        mpsc::UnboundedReceiver<HolderSide>,
    ) {
        use lptr_cap_terminal::holder::socket;
        socket::ensure_data_dir(data_dir).expect("the data directory must exist");
        let listener = tokio::net::UnixListener::bind(socket::socket_path(data_dir))
            .expect("the socket must bind");
        // A connect reaches only a holder that holds the lock.
        let lock = socket::take_lock(data_dir)
            .expect("the lock must open")
            .expect("no other holder runs");
        let (sides_tx, sides) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let _lock = lock;
            while let Ok((mut stream, _)) = listener.accept().await {
                let sides_tx = sides_tx.clone();
                tokio::spawn(async move {
                    if socket::exchange_hello(&mut stream, socket::HOLDER_PROTOCOL)
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let Ok(request) = socket::read_msg(&mut stream).await else {
                        return;
                    };
                    if !matches!(request, SessionMsg::Watch {}) {
                        let _ = sides_tx.send(HolderSide { request, stream });
                    }
                });
            }
        });
        (task, sides)
    }

    /// Take the next connection of the relay on the scripted holder, with
    /// a bound.
    async fn next_side(sides: &mut mpsc::UnboundedReceiver<HolderSide>) -> HolderSide {
        tokio::time::timeout(Duration::from_secs(10), sides.recv())
            .await
            .expect("the relay must connect")
            .expect("the scripted holder must run")
    }

    /// Read the next body of a stream, with a bound. The credit of the
    /// body goes back. The answer is nothing at the end of the stream.
    async fn next_body(session: &mut FakeSession, bound: Duration) -> Option<SessionMsg> {
        let body = tokio::time::timeout(bound, session.data.recv())
            .await
            .expect("a body or the end of the stream must come")?;
        let charge = data_charge(body.len());
        let _ = session.events.send(StreamEvent::Credit(charge)).await;
        Some(session_msg::decode(&body).expect("each body must decode"))
    }

    /// Wait until the relay took every event of the Controller from its
    /// channel, with a bound. A short pause then lets the relay act on
    /// the last one.
    async fn wait_events_taken(session: &FakeSession) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while session.events.capacity() < session.events.max_capacity() {
            assert!(Instant::now() < deadline, "the relay must take the events");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    /// The session of the scripted holder.
    const SCRIPTED_SESSION: &str = "abcd1234";

    /// Attach one Controller through the relay to the scripted holder.
    ///
    /// The holder answers `attached` with client 7. The Controller reads
    /// it. The answer holds the service, the Controller, and the holder
    /// end of the first connection.
    async fn attach_scripted(
        data_dir: &Path,
        sides: &mut mpsc::UnboundedReceiver<HolderSide>,
        control: bool,
    ) -> (Arc<TerminalService>, FakeSession, HolderSide) {
        let service = Arc::new(TerminalService::new(
            Arc::new(ProcessRegistry::new()),
            data_dir.to_path_buf(),
        ));
        let (handle, mut controller) = stream(1);
        service.serve(
            handle,
            DeviceId::from_spki(&[7u8; 91]),
            "rejoin".to_string(),
        );
        let request = body(&SessionMsg::SessionAttach {
            session: "load".to_string(),
            cols: (!control).then_some(80),
            rows: (!control).then_some(24),
            control,
            controller: None,
            rejoin: None,
        });
        controller
            .events
            .send(StreamEvent::Data(request))
            .await
            .expect("the request must reach the relay");
        let mut first = next_side(sides).await;
        assert!(
            matches!(
                &first.request,
                SessionMsg::SessionAttach { rejoin: None, .. }
            ),
            "the first attach: {:?}",
            first.request
        );
        first
            .send(&SessionMsg::Attached {
                session: SCRIPTED_SESSION.to_string(),
                name: "load".to_string(),
                pane: 1,
                client: 7,
            })
            .await;
        assert!(
            matches!(
                next_body(&mut controller, Duration::from_secs(10)).await,
                Some(SessionMsg::Attached { client: 7, .. })
            ),
            "the Controller reads the first attached"
        );
        (service, controller, first)
    }

    /// Follow one restart event of the scripted holder through the relay.
    ///
    /// Before the event the Controller sends `before`. The holder sends
    /// the event, and the relay closes the old connection after `before`.
    /// The Controller then sends `held`, and the relay takes it. The relay
    /// does not connect again while the holder keeps its end of the old
    /// connection. The holder then ends the old connection. The answer is
    /// the second connection: the rejoin of the relay.
    async fn follow_scripted_restart(
        sides: &mut mpsc::UnboundedReceiver<HolderSide>,
        controller: &FakeSession,
        mut first: HolderSide,
        before: &SessionMsg,
        held: &SessionMsg,
    ) -> HolderSide {
        controller
            .events
            .send(StreamEvent::Data(body(before)))
            .await
            .expect("the body must reach the relay");
        assert_eq!(first.next().await.as_ref(), Some(before));
        first
            .send(&SessionMsg::HolderRestarting { client: Some(7) })
            .await;
        assert_eq!(
            first.read_to_end().await,
            Vec::<SessionMsg>::new(),
            "the relay closes its write half after the event"
        );
        controller
            .events
            .send(StreamEvent::Data(body(held)))
            .await
            .expect("the body must reach the relay");
        wait_events_taken(controller).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(300), sides.recv())
                .await
                .is_err(),
            "the relay connects again only after the old connection ended"
        );
        drop(first);
        next_side(sides).await
    }

    /// A rejoin carries the last size and the client ID, and the held
    /// bodies follow the second `attached`.
    ///
    /// A Controller attaches at 80 by 24 through the relay to a scripted
    /// holder. It then resizes to 100 by 30. The holder sends the restart
    /// event, and the relay closes its write half. The Controller then
    /// types keys, and the relay holds them. The holder ends the old
    /// connection. The relay connects again with `session_attach`: the
    /// session ID, 100 by 30, no control flag, and `rejoin` 7. The holder
    /// answers `attached` and output. The held keys then reach the holder.
    /// The Controller reads the output, and no second `attached` and no
    /// restart event.
    ///
    /// Falsification: let the relay drop the held bodies at the rejoin. The
    /// keys then never reach the new connection, and the key assertion
    /// goes RED. Let the rejoin carry no size. The request assertion then
    /// goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_rejoin_carries_the_last_size_and_then_the_held_bodies() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (_holder, mut sides) = relay_holder(&data_dir);
        let (_service, mut controller, first) = attach_scripted(&data_dir, &mut sides, false).await;
        let keys = SessionMsg::Input {
            pane: 1,
            data: b"held keys".to_vec(),
        };
        let mut second = follow_scripted_restart(
            &mut sides,
            &controller,
            first,
            &SessionMsg::Resize {
                cols: 100,
                rows: 30,
            },
            &keys,
        )
        .await;
        assert!(
            matches!(
                &second.request,
                SessionMsg::SessionAttach {
                    session,
                    cols: Some(100),
                    rows: Some(30),
                    control: false,
                    controller: Some(_),
                    rejoin: Some(7),
                } if *session == format!("${SCRIPTED_SESSION}")
            ),
            "the rejoin names the session, the last size, and the client: {:?}",
            second.request
        );
        second
            .send(&SessionMsg::Attached {
                session: SCRIPTED_SESSION.to_string(),
                name: "load".to_string(),
                pane: 1,
                client: 7,
            })
            .await;
        let output = SessionMsg::Output {
            pane: 1,
            data: b"after the rejoin".to_vec(),
        };
        second.send(&output).await;
        assert_eq!(
            second.next().await,
            Some(keys),
            "the held keys reach the new connection"
        );
        assert_eq!(
            next_body(&mut controller, Duration::from_secs(10)).await,
            Some(output),
            "the Controller reads no second attached and no restart event"
        );
        assert_eq!(controller.violations.load(Ordering::SeqCst), 0);
    }

    /// A detach that the relay holds at the restart event leaves its slot
    /// at the rejoin.
    ///
    /// A Controller attaches through the relay at 80 by 24 and resizes to
    /// 100 by 30. After the restart event it sends `detach`, and the relay
    /// holds it. The relay still connects again: `session_attach` with
    /// `rejoin` 7 and no size. The slot thus does not count in the size
    /// rule. After the second `attached` the held detach reaches the new
    /// connection, and the slot leaves there. The Controller then reads
    /// `detached`.
    ///
    /// Falsification: let the relay end the attach at a held detach, as at
    /// a detach that the old holder took. The relay then never connects
    /// again, and the wait for the rejoin goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_held_detach_leaves_its_slot_at_the_rejoin() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (_holder, mut sides) = relay_holder(&data_dir);
        let (_service, mut controller, first) = attach_scripted(&data_dir, &mut sides, false).await;
        let mut second = follow_scripted_restart(
            &mut sides,
            &controller,
            first,
            &SessionMsg::Resize {
                cols: 100,
                rows: 30,
            },
            &SessionMsg::Detach {},
        )
        .await;
        assert!(
            matches!(
                &second.request,
                SessionMsg::SessionAttach {
                    cols: None,
                    rows: None,
                    control: false,
                    rejoin: Some(7),
                    ..
                }
            ),
            "the rejoin of a held detach carries no size: {:?}",
            second.request
        );
        second
            .send(&SessionMsg::Attached {
                session: SCRIPTED_SESSION.to_string(),
                name: "load".to_string(),
                pane: 1,
                client: 7,
            })
            .await;
        assert_eq!(
            second.next().await,
            Some(SessionMsg::Detach {}),
            "the held detach reaches the new connection"
        );
        let detached = SessionMsg::Detached {
            reason: lptr_cap_terminal::holder::REASON_DETACH.to_string(),
        };
        second.send(&detached).await;
        assert_eq!(
            next_body(&mut controller, Duration::from_secs(10)).await,
            Some(detached),
            "the Controller reads the detach of the new holder"
        );
    }

    /// A scrollback fetch that the old holder did not answer gets
    /// `restart_running` at the restart event.
    ///
    /// A control Controller attaches through the relay. Its fetch 4 gets
    /// an answer. Its fetch 5 reaches the old holder, which sends the
    /// restart event and no answer. The Controller then reads the error
    /// `restart_running` with the ID 5, and no error for the fetch 4.
    ///
    /// Falsification: let the relay drop the list of the fetches that
    /// wait. The Controller then reads nothing, and the wait for the
    /// error goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_fetch_without_an_answer_gets_restart_running_at_the_event() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (_holder, mut sides) = relay_holder(&data_dir);
        let (_service, mut controller, mut first) =
            attach_scripted(&data_dir, &mut sides, true).await;
        let fetch = |id| SessionMsg::Scrollback {
            id,
            pane: 1,
            start: 0,
            count: 10,
        };
        controller
            .events
            .send(StreamEvent::Data(body(&fetch(4))))
            .await
            .expect("the fetch must reach the relay");
        assert_eq!(first.next().await, Some(fetch(4)));
        let answer = SessionMsg::ScrollbackLines {
            id: 4,
            pane: 1,
            data: b"line".to_vec(),
            more: false,
        };
        first.send(&answer).await;
        assert_eq!(
            next_body(&mut controller, Duration::from_secs(10)).await,
            Some(answer)
        );
        let _second = follow_scripted_restart(
            &mut sides,
            &controller,
            first,
            &fetch(5),
            &SessionMsg::Continue {},
        )
        .await;
        assert_eq!(
            next_body(&mut controller, Duration::from_secs(10)).await,
            Some(SessionMsg::Error {
                code: ERR_RESTART_RUNNING.to_string(),
                id: Some(5),
            }),
            "the fetch 5 gets an error, and the fetch 4 none"
        );
    }

    /// An `output` message whose body is exactly `len` bytes long.
    fn output_of_len(len: usize) -> SessionMsg {
        (0..len)
            .map(|data| SessionMsg::Output {
                pane: 1,
                data: vec![b'x'; data],
            })
            .find(|message| encode(message).map(|body| body.len()) == Ok(len))
            .expect("an output body of that length must exist")
    }

    /// The relay gives the charge of the restart event back to its window.
    ///
    /// A Controller attaches through the relay and rejoins after one
    /// restart event. It then takes the bodies of the new connection and
    /// gives no credit back. The new holder sends bodies whose charges
    /// leave exactly one frame charge in a full window, then one more
    /// body. That last body reaches the Controller only when the window
    /// lost no charge to the event.
    ///
    /// Falsification: let the relay keep the charge of the event body.
    /// The window then holds less than one frame charge, and the wait for
    /// the last body goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_relay_gives_back_the_charge_of_the_event() {
        use lptr_proto::MIN_DATA_CHARGE;
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (_holder, mut sides) = relay_holder(&data_dir);
        let (_service, mut controller, first) = attach_scripted(&data_dir, &mut sides, false).await;
        let mut second = follow_scripted_restart(
            &mut sides,
            &controller,
            first,
            &SessionMsg::Resize {
                cols: 100,
                rows: 30,
            },
            &SessionMsg::Continue {},
        )
        .await;
        let spare = INITIAL_STREAM_CREDIT - data_charge(MAX_BODY_BYTES);
        let small = usize::try_from(MIN_DATA_CHARGE).expect("a length");
        let rest = usize::try_from(spare % MIN_DATA_CHARGE).expect("a length");
        let count = usize::try_from(spare / MIN_DATA_CHARGE).expect("a count");
        let mut bodies: Vec<SessionMsg> = Vec::new();
        if rest == 0 {
            bodies.extend((0..count).map(|_| output_of_len(small)));
        } else {
            bodies.extend((1..count).map(|_| output_of_len(small)));
            bodies.push(output_of_len(small + rest));
        }
        let charged: u32 = bodies
            .iter()
            .map(|message| data_charge(encode(message).expect("encodes").len()))
            .sum();
        assert_eq!(charged, spare, "the bodies fill the window to one frame");
        let last = output_of_len(small);
        bodies.push(last.clone());
        let expected = bodies.len();
        let writer = tokio::spawn(async move {
            second
                .send(&SessionMsg::Attached {
                    session: SCRIPTED_SESSION.to_string(),
                    name: "load".to_string(),
                    pane: 1,
                    client: 7,
                })
                .await;
            for message in &bodies {
                second.send(message).await;
            }
            second
        });
        let mut taken = Vec::with_capacity(expected);
        while taken.len() < expected {
            let body = tokio::time::timeout(Duration::from_secs(10), controller.data.recv())
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "the relay read {} of {expected} bodies of the new connection",
                        taken.len()
                    )
                })
                .expect("the stream must stay open");
            taken.push(session_msg::decode(&body).expect("each body must decode"));
        }
        assert_eq!(taken.last(), Some(&last), "the last body came");
        let _second = writer.await.expect("the writer must not panic");
    }

    /// A detach that the old holder took before the restart event ends the
    /// attach. The end comes with the end of the old connection.
    ///
    /// A Controller attaches through the relay to a scripted holder and
    /// sends `detach`. The old holder reads it and then sends the restart
    /// event, as when the two cross. The relay closes its write half, and
    /// the holder ends the old connection. The relay then never connects
    /// again. The Controller reads `detached`, and the relay closes the
    /// stream.
    ///
    /// Falsification: let the relay mark every detach as held for the new
    /// connection. The relay then connects again, and the assertion that
    /// no rejoin comes goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_detach_that_the_old_holder_took_ends_the_attach() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (_holder, mut sides) = relay_holder(&data_dir);
        let (_service, mut controller, mut first) =
            attach_scripted(&data_dir, &mut sides, false).await;
        controller
            .events
            .send(StreamEvent::Data(body(&SessionMsg::Detach {})))
            .await
            .expect("the detach must reach the relay");
        assert_eq!(
            first.next().await,
            Some(SessionMsg::Detach {}),
            "the old holder takes the detach"
        );
        first
            .send(&SessionMsg::HolderRestarting { client: Some(7) })
            .await;
        assert_eq!(
            first.read_to_end().await,
            Vec::<SessionMsg>::new(),
            "the relay closes its write half after the event"
        );
        drop(first);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), sides.recv())
                .await
                .is_err(),
            "the relay never connects again"
        );
        assert_eq!(
            next_body(&mut controller, Duration::from_secs(10)).await,
            Some(SessionMsg::Detached {
                reason: lptr_cap_terminal::holder::REASON_DETACH.to_string(),
            }),
            "the Controller reads the end of its attach"
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while controller.closes.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline, "the relay must close the stream");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// The relay gives the charge of a refused attach body back to its
    /// window.
    ///
    /// The first attach of a Controller meets a restart, and the scripted
    /// holder refuses it with `restart_running`. The holder then ends that
    /// connection. The relay sends the same attach again on a new
    /// connection, and the holder answers `attached`. The Controller reads
    /// it and from then on gives no credit back. The holder sends bodies
    /// whose charges leave exactly one frame charge in a full window, then
    /// one more body. That last body reaches the Controller only when the
    /// window lost no charge to the refusal.
    ///
    /// Falsification: let the relay keep the charge of the refused body.
    /// The window then holds less than one frame charge, and the wait for
    /// the last body goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_relay_gives_back_the_charge_of_a_refused_attach() {
        use lptr_proto::MIN_DATA_CHARGE;
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (_holder, mut sides) = relay_holder(&data_dir);
        let service = Arc::new(TerminalService::new(
            Arc::new(ProcessRegistry::new()),
            data_dir.clone(),
        ));
        let (handle, mut controller) = stream(1);
        service.serve(
            handle,
            DeviceId::from_spki(&[7u8; 91]),
            "refused".to_string(),
        );
        controller
            .events
            .send(StreamEvent::Data(body(&SessionMsg::SessionAttach {
                session: "load".to_string(),
                cols: Some(80),
                rows: Some(24),
                control: false,
                controller: None,
                rejoin: None,
            })))
            .await
            .expect("the request must reach the relay");
        let mut first = next_side(&mut sides).await;
        first
            .send(&SessionMsg::Error {
                code: ERR_RESTART_RUNNING.to_string(),
                id: None,
            })
            .await;
        drop(first);
        let mut second = next_side(&mut sides).await;
        assert!(
            matches!(
                &second.request,
                SessionMsg::SessionAttach { rejoin: None, .. }
            ),
            "the relay sends the same attach again: {:?}",
            second.request
        );
        let spare = INITIAL_STREAM_CREDIT - data_charge(MAX_BODY_BYTES);
        let small = usize::try_from(MIN_DATA_CHARGE).expect("a length");
        let rest = usize::try_from(spare % MIN_DATA_CHARGE).expect("a length");
        let count = usize::try_from(spare / MIN_DATA_CHARGE).expect("a count");
        let mut bodies: Vec<SessionMsg> = Vec::new();
        if rest == 0 {
            bodies.extend((0..count).map(|_| output_of_len(small)));
        } else {
            bodies.extend((1..count).map(|_| output_of_len(small)));
            bodies.push(output_of_len(small + rest));
        }
        let charged: u32 = bodies
            .iter()
            .map(|message| data_charge(encode(message).expect("encodes").len()))
            .sum();
        assert_eq!(charged, spare, "the bodies fill the window to one frame");
        let last = output_of_len(small);
        bodies.push(last.clone());
        let attached = SessionMsg::Attached {
            session: SCRIPTED_SESSION.to_string(),
            name: "load".to_string(),
            pane: 1,
            client: 7,
        };
        // The relay reads the `attached` of the new connection outside the
        // window. The Controller thus gives no credit back for it.
        let mut expected = vec![attached.clone()];
        expected.extend(bodies.iter().cloned());
        let writer = tokio::spawn(async move {
            second.send(&attached).await;
            for message in &bodies {
                second.send(message).await;
            }
            second
        });
        let mut taken = Vec::with_capacity(expected.len());
        while taken.len() < expected.len() {
            let body = tokio::time::timeout(Duration::from_secs(10), controller.data.recv())
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "the Controller read {} of {} bodies",
                        taken.len(),
                        expected.len()
                    )
                })
                .expect("the stream must stay open");
            taken.push(session_msg::decode(&body).expect("each body must decode"));
        }
        assert_eq!(
            taken, expected,
            "the Controller reads no refusal, then the attach and every body"
        );
        let _second = writer.await.expect("the writer must not panic");
    }

    /// A control client rejoins with its control flag and no size.
    ///
    /// A control Controller attaches through the relay to a scripted
    /// holder. It sends `continue` before the restart event and after it.
    /// The relay connects again with `session_attach`: the control flag,
    /// no size, and `rejoin` 7. After the second `attached` the held
    /// `continue` reaches the holder.
    ///
    /// Falsification: let the rejoin drop the control flag. The request
    /// assertion then goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_control_rejoin_keeps_its_control_flag() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (_holder, mut sides) = relay_holder(&data_dir);
        let (_service, controller, first) = attach_scripted(&data_dir, &mut sides, true).await;
        let mut second = follow_scripted_restart(
            &mut sides,
            &controller,
            first,
            &SessionMsg::Continue {},
            &SessionMsg::Continue {},
        )
        .await;
        assert!(
            matches!(
                &second.request,
                SessionMsg::SessionAttach {
                    cols: None,
                    rows: None,
                    control: true,
                    rejoin: Some(7),
                    ..
                }
            ),
            "the rejoin keeps the control flag: {:?}",
            second.request
        );
        second
            .send(&SessionMsg::Attached {
                session: SCRIPTED_SESSION.to_string(),
                name: "load".to_string(),
                pane: 1,
                client: 7,
            })
            .await;
        assert_eq!(
            second.next().await,
            Some(SessionMsg::Continue {}),
            "the held body reaches the new connection"
        );
    }

    /// The bodies that the relay holds at the restart event reach the old
    /// connection before the rejoin.
    ///
    /// The scripted holder reads nothing on the old connection, as a holder
    /// whose pane is full. The Controller sends 24 bodies of 30 000 bytes.
    /// The holder sends the restart event. The relay does not connect again
    /// while the holder keeps its write half open. The holder then closes
    /// its write half. It answers the first rejoin with `restart_running`,
    /// as a holder whose old attach still holds the client ID. It then
    /// reads the old connection to its end. Every byte of the 24 bodies is
    /// there, in order, and the credit of each one went back. The next
    /// rejoin gets `attached`, and a later body reaches the new connection.
    ///
    /// Falsification: let the relay abort its old writer at the restart
    /// event. The bodies that wait in the writer then go nowhere, and the
    /// byte count goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn bodies_held_at_the_event_reach_the_old_connection_first() {
        use tokio::io::AsyncWriteExt;
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (_holder, mut sides) = relay_holder(&data_dir);
        let (_service, controller, mut first) = attach_scripted(&data_dir, &mut sides, false).await;
        let mut sent = 0usize;
        for number in 0..24u8 {
            let data = vec![number; 30_000];
            sent += data.len();
            controller
                .events
                .send(StreamEvent::Data(body(&SessionMsg::Input {
                    pane: 1,
                    data,
                })))
                .await
                .expect("the body must reach the relay");
        }
        wait_events_taken(&controller).await;
        first
            .send(&SessionMsg::HolderRestarting { client: Some(7) })
            .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(300), sides.recv())
                .await
                .is_err(),
            "the relay connects again only after the end of the old connection"
        );
        first
            .stream
            .shutdown()
            .await
            .expect("the write half must close");
        let mut try_one = next_side(&mut sides).await;
        assert!(
            matches!(
                try_one.request,
                SessionMsg::SessionAttach {
                    rejoin: Some(7),
                    ..
                }
            ),
            "the first try is the rejoin: {:?}",
            try_one.request
        );
        try_one
            .send(&SessionMsg::Error {
                code: ERR_RESTART_RUNNING.to_string(),
                id: None,
            })
            .await;
        let mut got = 0usize;
        let mut order = Vec::new();
        for message in first.read_to_end().await {
            match message {
                SessionMsg::Input { data, .. } => {
                    got += data.len();
                    order.extend(data.first().copied());
                }
                other => panic!("only the keys reach the old connection: {other:?}"),
            }
        }
        assert_eq!(
            got, sent,
            "every body of the event reaches the old connection: {got} of {sent} bytes"
        );
        assert_eq!(
            order,
            (0..24u8).collect::<Vec<_>>(),
            "the bodies keep their order"
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while controller.granted.load(Ordering::SeqCst) < sent as u64 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let granted = controller.granted.load(Ordering::SeqCst);
        assert!(
            granted >= sent as u64,
            "the credit of each body goes back: {granted} of {sent} bytes"
        );
        let mut second = next_side(&mut sides).await;
        assert!(
            matches!(
                second.request,
                SessionMsg::SessionAttach {
                    rejoin: Some(7),
                    ..
                }
            ),
            "the next try is the rejoin: {:?}",
            second.request
        );
        second
            .send(&SessionMsg::Attached {
                session: SCRIPTED_SESSION.to_string(),
                name: "load".to_string(),
                pane: 1,
                client: 7,
            })
            .await;
        let after = SessionMsg::Input {
            pane: 1,
            data: b"after the rejoin".to_vec(),
        };
        controller
            .events
            .send(StreamEvent::Data(body(&after)))
            .await
            .expect("the body must reach the relay");
        assert_eq!(
            second.next().await,
            Some(after),
            "a later body reaches the new connection"
        );
    }

    /// A free holder lock after the restart event gives `holder_lost` at
    /// once.
    ///
    /// A Controller attaches through the relay to a scripted holder. The
    /// holder sends the restart event. The holder then ends: its lock is
    /// free, and the old connection closes. The Controller reads
    /// `holder_lost` within 2 s, far inside the rejoin bound of 15 s, and
    /// its stream ends.
    ///
    /// Falsification: let a free lock count as a failed try. The relay then
    /// tries until its bound, and the 2 s assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_free_lock_after_the_restart_event_gives_holder_lost_at_once() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (holder, mut sides) = relay_holder(&data_dir);
        let (_service, mut controller, mut first) =
            attach_scripted(&data_dir, &mut sides, false).await;
        first
            .send(&SessionMsg::HolderRestarting { client: Some(7) })
            .await;
        assert!(
            first.read_to_end().await.is_empty(),
            "the relay closes its write half after the event"
        );
        holder.abort();
        let _ = holder.await;
        let ended = Instant::now();
        drop(first);
        let answer = next_body(&mut controller, Duration::from_secs(2)).await;
        assert!(
            matches!(
                &answer,
                Some(SessionMsg::Error { code, .. }) if code == ERR_HOLDER_LOST
            ),
            "the Controller reads holder_lost: {answer:?}"
        );
        assert!(
            ended.elapsed() < Duration::from_secs(2),
            "the answer comes at once: {:?}",
            ended.elapsed()
        );
        assert_eq!(
            next_body(&mut controller, Duration::from_secs(2)).await,
            None,
            "the stream ends after holder_lost"
        );
    }

    /// A rejoin that meets `restart_running` until the bound gives
    /// `holder_lost` at 15 s.
    ///
    /// A Controller attaches through the relay to a scripted holder. The
    /// holder sends the restart event and ends the old connection. The
    /// first rejoin of the relay reaches the holder. The time of the test
    /// then stops, and it moves to the next timer when every task waits.
    /// The holder answers each rejoin with `restart_running`, as a holder
    /// whose restart never ends. The Controller reads `holder_lost` at the
    /// rejoin bound of 15 s after the event, within 1 s.
    ///
    /// A paused clock moves also while a socket of the test waits. The
    /// relay sets its bound at the event, so the clock stops only after
    /// the first rejoin. The same jump can end a try of the relay at its
    /// bound, so the test counts no tries.
    ///
    /// Falsification: let the rejoin bound be one day. The Controller then
    /// reads nothing within 16 s, and the wait for its answer goes RED.
    #[tokio::test]
    async fn a_rejoin_that_meets_restart_running_ends_at_the_bound() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (_holder, mut sides) = relay_holder(&data_dir);
        let (_service, mut controller, mut first) =
            attach_scripted(&data_dir, &mut sides, false).await;
        let event = Instant::now();
        first
            .send(&SessionMsg::HolderRestarting { client: Some(7) })
            .await;
        assert!(
            first.read_to_end().await.is_empty(),
            "the relay closes its write half after the event"
        );
        drop(first);
        let try_one = next_side(&mut sides).await;
        tokio::time::pause();
        let bound = lptr_cap_terminal::holder::pane::REJOIN_BOUND;
        let refuse = tokio::spawn(async move {
            let mut next = Some(try_one);
            while let Some(mut side) = next {
                assert!(
                    matches!(
                        side.request,
                        SessionMsg::SessionAttach {
                            rejoin: Some(7),
                            ..
                        }
                    ),
                    "each try is the rejoin: {:?}",
                    side.request
                );
                side.send(&SessionMsg::Error {
                    code: ERR_RESTART_RUNNING.to_string(),
                    id: None,
                })
                .await;
                next = sides.recv().await;
            }
        });
        let answer = next_body(&mut controller, bound + Duration::from_secs(1)).await;
        let waited = event.elapsed();
        assert!(
            matches!(
                &answer,
                Some(SessionMsg::Error { code, .. }) if code == ERR_HOLDER_LOST
            ),
            "the Controller reads holder_lost: {answer:?}"
        );
        assert!(
            waited >= bound - Duration::from_secs(1) && waited <= bound + Duration::from_secs(1),
            "the wait ends at the rejoin bound: {waited:?}"
        );
        refuse.abort();
    }

    /// A first attach that names a rejoin gets a new client ID.
    ///
    /// Controller A attaches through the relay to a scripted holder and
    /// gets client 7. Controller B then sends `session_attach` with
    /// `rejoin` 7, the ID of client A. The holder reads the attach of B
    /// with no `rejoin` and with the Controller of the Service. It answers
    /// `attached` with client 8, and B reads client 8.
    ///
    /// Falsification: let the relay pass the `rejoin` field of the first
    /// request. The holder then reads `rejoin` 7, and the request
    /// assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_first_attach_that_names_a_rejoin_gets_a_new_client() {
        let tmp = tempfile::tempdir().expect("the directory must open");
        let data_dir = tmp.path().join("data");
        let (_holder, mut sides) = relay_holder(&data_dir);
        let (service, _first_controller, _first) =
            attach_scripted(&data_dir, &mut sides, false).await;
        let (handle, mut controller) = stream(2);
        service.serve(
            handle,
            DeviceId::from_spki(&[8u8; 91]),
            "forged rejoin".to_string(),
        );
        let request = body(&SessionMsg::SessionAttach {
            session: "load".to_string(),
            cols: Some(80),
            rows: Some(24),
            control: false,
            controller: None,
            rejoin: Some(7),
        });
        controller
            .events
            .send(StreamEvent::Data(request))
            .await
            .expect("the request must reach the relay");
        let mut side = next_side(&mut sides).await;
        assert!(
            matches!(
                &side.request,
                SessionMsg::SessionAttach {
                    rejoin: None,
                    controller: Some(_),
                    ..
                }
            ),
            "the holder reads the attach with no rejoin: {:?}",
            side.request
        );
        side.send(&SessionMsg::Attached {
            session: SCRIPTED_SESSION.to_string(),
            name: "load".to_string(),
            pane: 1,
            client: 8,
        })
        .await;
        assert!(
            matches!(
                next_body(&mut controller, Duration::from_secs(10)).await,
                Some(SessionMsg::Attached { client: 8, .. })
            ),
            "the Controller reads a new client ID"
        );
        assert_eq!(controller.violations.load(Ordering::SeqCst), 0);
    }
}
