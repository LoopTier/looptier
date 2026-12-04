//! The clipboard capability of the Service.
//!
//! The Target side gives each admitted `clipboard` stream to the
//! provider of `lptr-cap-clipboard`. The Controller side serves the IPC
//! commands `clipboard_get` and `clipboard_set`. Each command opens one
//! `clipboard` stream on the path of a terminal command: the dial gate of
//! the Point, the Session settle, and the gate of the Target.

use crate::ipc_server::{
    exec_session_lost, open_capability_stream, open_capability_stream_on_session, peer_code_detail,
    session_end_msg, timed_write_msg,
};
use crate::{Capability, Daemon, Provider, StreamEvent, StreamHandle};
use lptr_cap_clipboard::clip_msg::{self, ClipMsg, ItemType, Origin, SHA256_LEN, TypeSize, Want};
use lptr_cap_clipboard::{
    ClipStream, ClipboardService, EndState, GrantCheck, Inbound, Peer, Resolver, StreamGone,
};
use lptr_identity::DeviceId;
use lptr_ipc::*;
use lptr_trust::store::TrustStore;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

impl Provider for ClipboardService {
    fn capability(&self) -> Capability {
        Capability::Clipboard
    }
}

/// One admitted stream, as the clipboard task reads and writes it.
struct ClipHandle(StreamHandle);

impl ClipStream for ClipHandle {
    async fn next_event(&mut self) -> Inbound {
        match self.0.recv().await {
            Some(StreamEvent::Data(body)) => Inbound::Body(body),
            Some(StreamEvent::Credit(_)) => Inbound::Credit,
            Some(StreamEvent::Closed) | None => Inbound::Closed,
        }
    }

    async fn send(&mut self, body: Vec<u8>) -> Result<(), StreamGone> {
        self.0.send(body).await.map_err(|_| StreamGone)
    }

    async fn send_unless_ended(
        &mut self,
        body: Vec<u8>,
        end: &EndState,
    ) -> Result<bool, StreamGone> {
        // The wait for room in the stream comes first. The hand-over
        // then puts the body in the stream with no wait, under the lock
        // of the end state.
        let permit = self.0.reserve().await.map_err(|_| StreamGone)?;
        Ok(end.hand_over(move || permit.send(body)).is_some())
    }

    async fn grant_credit(&mut self, bytes: u32) {
        let _ = self.0.grant_credit(bytes).await;
    }

    async fn close(&mut self) {
        self.0.close().await;
    }

    async fn report_violation(&mut self) {
        self.0.report_violation().await;
    }
}

/// The lookup of a full Device ID in the trusted Point records.
///
/// A short ID that names no record, or more than one, gives nothing.
pub(crate) fn resolver(trust_store: &Arc<Mutex<TrustStore>>) -> Resolver {
    let trust_store = Arc::clone(trust_store);
    Arc::new(move |short_id: &str| {
        let store = trust_store.lock().ok()?;
        let mut found = store
            .peers()
            .filter(|record| record.device_id.short() == short_id);
        let first = found.next()?;
        found.next().is_none().then(|| first.device_id.full())
    })
}

/// The grant check of each clipboard stream.
///
/// The check takes the trust store lock, as the revoke does. An ID that
/// does not parse holds no grant.
pub(crate) fn grant_check(trust_store: &Arc<Mutex<TrustStore>>) -> GrantCheck {
    let trust_store = Arc::clone(trust_store);
    Arc::new(move |peer_id: &str| {
        DeviceId::parse(peer_id).is_ok_and(|peer| crate::has_grant(&trust_store, &peer))
    })
}

/// Serve one admitted clipboard stream of a peer in a task.
///
/// The peer comes from the handshake of the Session. The origin of an
/// item that the peer writes therefore names the real Controller.
pub(crate) fn serve(service: &Arc<ClipboardService>, handle: StreamHandle, peer: &DeviceId) {
    let service = Arc::clone(service);
    let peer = Peer {
        id: peer.full(),
        short_id: peer.short(),
    };
    tokio::spawn(async move {
        service.serve(ClipHandle(handle), peer).await;
    });
}

/// Take the next message body of a stream.
///
/// A credit event carries no body. The answer is nothing at the close.
async fn next_body(handle: &mut StreamHandle) -> Option<Vec<u8>> {
    loop {
        match handle.recv().await {
            Some(StreamEvent::Data(body)) => return Some(body),
            Some(StreamEvent::Credit(_)) => continue,
            Some(StreamEvent::Closed) | None => return None,
        }
    }
}

/// Take the next body of the Target within the wait bound of one
/// message.
///
/// The Target answers each message of the flow within
/// [`crate::EXEC_ACK_BOUND`]. A silent Target gives nothing, as a closed
/// stream does.
async fn next_target_body(handle: &mut StreamHandle) -> Option<Vec<u8>> {
    tokio::time::timeout(crate::EXEC_ACK_BOUND, next_body(handle))
        .await
        .ok()
        .flatten()
}

/// Tell the client that the Target admitted the clipboard stream.
///
/// The update ends the first-reply deadline of the client. A large
/// upload or a slow answer therefore never meets that deadline.
async fn send_ready(writer: &mut OwnedWriteHalf) -> Result<(), CodecError> {
    timed_write_msg(writer, &update(&ClipboardUpdate::Ready)?).await
}

/// The error of a request with bad parameters.
fn invalid_params() -> ServerMsg {
    ServerMsg::err(IpcError::simple("invalid_params", "error-invalid-params"))
}

/// The error of one code that the Target sent.
///
/// A clipboard code keeps its catalog line. Every other code takes the
/// internal error with the word of an honest peer as the detail.
fn target_error(code: &str) -> IpcError {
    if let Some(key) = clipboard_error_key(code) {
        return IpcError::simple(code, key);
    }
    let mut args = BTreeMap::new();
    args.insert("detail".to_string(), peer_code_detail(code));
    IpcError::with_args("internal_error", "error-internal", args)
}

/// Encode one update of a reply stream.
fn update(body: &ClipboardUpdate) -> Result<ServerMsg, CodecError> {
    Ok(ServerMsg::Update {
        body: encode_body(body)?,
    })
}

/// The type list of an item in the IPC form.
fn ipc_types(types: &[TypeSize]) -> Vec<ClipboardType> {
    types
        .iter()
        .map(|entry| ClipboardType {
            kind: entry.kind.as_word().to_string(),
            size: entry.size,
        })
        .collect()
}

/// The origin of an item in the IPC form.
fn ipc_origin(origin: Origin) -> ClipboardOrigin {
    match origin {
        Origin::Target => ClipboardOrigin {
            kind: "target".to_string(),
            id: None,
            short_id: None,
        },
        Origin::Controller { id, short_id } => ClipboardOrigin {
            kind: "controller".to_string(),
            id: Some(id),
            short_id: Some(short_id),
        },
    }
}

/// Handle the `clipboard_get` command with its streaming reply.
///
/// The flow opens one clipboard stream, sends the `ready` update to the
/// client, and sends `clip_get`. It relays the header, each chunk, and
/// the end of the Target as updates. The client checks the hash. A body out of order breaks the protocol, and
/// the Session closes.
pub(crate) async fn handle_get_flow(
    daemon: &Arc<Daemon>,
    params: &[u8],
    _reader: OwnedReadHalf,
    writer: &mut OwnedWriteHalf,
) -> Result<(), CodecError> {
    let Ok(params) = decode_body::<ClipboardGetParams>(params) else {
        return timed_write_msg(writer, &invalid_params()).await;
    };
    let Some(want) = Want::from_word(&params.want) else {
        return timed_write_msg(writer, &invalid_params()).await;
    };
    let Ok(request) = clip_msg::encode(&ClipMsg::ClipGet { want }) else {
        return timed_write_msg(writer, &invalid_params()).await;
    };
    let opened = open_capability_stream(
        daemon,
        &params.point,
        params.network.as_deref(),
        Capability::Clipboard,
    )
    .await;
    let mut handle = match opened {
        Ok((handle, _peer)) => handle,
        Err(reply) => return timed_write_msg(writer, &reply).await,
    };
    send_ready(writer).await?;
    if handle.send(request).await.is_err() {
        return timed_write_msg(writer, &exec_session_lost()).await;
    }
    let reply = match relay(&mut handle, writer, Feed::Get(want), None).await? {
        Relayed::Final(reply) => reply,
        Relayed::Closed | Relayed::ClientGone => exec_session_lost(),
    };
    handle.close().await;
    timed_write_msg(writer, &reply).await
}

/// Handle the `clipboard_watch` command with its streaming reply.
///
/// The flow opens one clipboard stream, sends the `ready` update to the
/// client, and sends `clip_watch`. It relays each item of the Target as
/// updates, until the client closes the connection. The client checks
/// the hash of each item.
///
/// At a revoke of the grant, the Target sends its end code on the stream
/// before the close. The client then gets `no_grant`. A stream that closes
/// with no end gets the end reason of its own Session. The flow opens no
/// other stream, dials nothing, and never resumes the watch.
pub(crate) async fn handle_watch_flow(
    daemon: &Arc<Daemon>,
    params: &[u8],
    reader: OwnedReadHalf,
    writer: &mut OwnedWriteHalf,
) -> Result<(), CodecError> {
    let Ok(params) = decode_body::<ClipboardWatchParams>(params) else {
        return timed_write_msg(writer, &invalid_params()).await;
    };
    let include_concealed = params.include_concealed;
    let Ok(request) = clip_msg::encode(&ClipMsg::ClipWatch { include_concealed }) else {
        return timed_write_msg(writer, &invalid_params()).await;
    };
    let opened = open_capability_stream_on_session(
        daemon,
        &params.point,
        params.network.as_deref(),
        Capability::Clipboard,
    )
    .await;
    let (mut handle, session) = match opened {
        Ok((handle, _peer, session)) => (handle, session),
        Err(reply) => return timed_write_msg(writer, &reply).await,
    };
    send_ready(writer).await?;
    if handle.send(request).await.is_err() {
        return timed_write_msg(writer, &exec_session_lost()).await;
    }
    let mut gone = tokio::spawn(client_gone(reader));
    let relayed = relay(
        &mut handle,
        writer,
        Feed::Watch { include_concealed },
        Some(&mut gone),
    )
    .await;
    gone.abort();
    handle.close().await;
    match relayed? {
        Relayed::Final(reply) => crate::ipc_server::write_server_msg(writer, &reply).await,
        Relayed::Closed => {
            crate::ipc_server::write_server_msg(writer, &session_end_msg(&session).await).await
        }
        Relayed::ClientGone => Ok(()),
    }
}

/// Wait until the client of a watch is gone.
///
/// The client sends nothing during a watch. Any message, and the end of
/// the connection, end the watch.
async fn client_gone(mut reader: OwnedReadHalf) {
    let _ = read_msg::<ClientMsg>(&mut reader).await;
}

/// What the relay reads from the Target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Feed {
    /// One item of the wanted type.
    Get(Want),
    /// One item per change, until the client or the Target ends it.
    Watch {
        /// The data of a concealed or transient item follows too.
        include_concealed: bool,
    },
}

impl Feed {
    /// The types that the Target sends for an item of this header, in
    /// their order.
    ///
    /// A get sends its selected type. A watch sends every type of the
    /// item: the text first, then the image. The order comes from this
    /// rule, never from the header of the peer.
    fn kinds(self, types: &[TypeSize]) -> Vec<ItemType> {
        match self {
            Feed::Get(want) => vec![selected_type(want, types)],
            Feed::Watch { .. } => [ItemType::Text, ItemType::Image]
                .into_iter()
                .filter(|kind| types.iter().any(|entry| entry.kind == *kind))
                .collect(),
        }
    }

    /// Return true when the header lists its types in the order of the
    /// feed.
    ///
    /// A watch header lists the text before the image.
    fn in_order(self, types: &[TypeSize]) -> bool {
        match self {
            Feed::Get(_) => true,
            Feed::Watch { .. } => types.iter().map(|entry| entry.kind).eq(self.kinds(types)),
        }
    }

    /// Return true when the item of this header sends its header alone.
    fn hidden(self, concealed: bool, transient: bool) -> bool {
        matches!(
            self,
            Feed::Watch {
                include_concealed: false
            }
        ) && (concealed || transient)
    }
}

/// How a relay ended.
#[derive(Debug)]
enum Relayed {
    /// The flow ends with this final.
    Final(ServerMsg),
    /// The stream closed between two items of a watch, or in an item.
    Closed,
    /// The client of a watch is gone.
    ClientGone,
}

/// The step of the answer of a `clip_get` or a `clip_watch`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum GetStep {
    /// The header or an error comes next.
    Header,
    /// A chunk or the end comes next.
    Data {
        /// The types of the header.
        types: Vec<TypeSize>,
        /// The types that the Target still sends, the current one first.
        kinds: Vec<ItemType>,
        /// The bytes of the current type so far.
        received: u64,
    },
}

/// Take the next body of the Target before the header of an item.
///
/// A get waits within the bound of one message. A watch waits until the
/// next change, the close of the stream, or the end of the client.
async fn next_header_body(
    handle: &mut StreamHandle,
    gone: Option<&mut tokio::task::JoinHandle<()>>,
) -> Result<Option<Vec<u8>>, Relayed> {
    let Some(gone) = gone else {
        return Ok(next_target_body(handle).await);
    };
    tokio::select! {
        body = next_body(handle) => Ok(body),
        _ = gone => Err(Relayed::ClientGone),
    }
}

/// The type that the Target must send for a request.
///
/// With `any`, text wins when the header lists it.
fn selected_type(want: Want, types: &[TypeSize]) -> ItemType {
    match want {
        Want::Text => ItemType::Text,
        Want::Image => ItemType::Image,
        Want::Any if types.iter().any(|entry| entry.kind == ItemType::Text) => ItemType::Text,
        Want::Any => ItemType::Image,
    }
}

/// Check the end of one type of an item against the request and the
/// header.
///
/// The end must name the expected type, which the header lists with the
/// size of the end. The bytes of the chunks must meet that size.
fn end_fits(
    expected: ItemType,
    types: &[TypeSize],
    kind: ItemType,
    size: u64,
    received: u64,
) -> bool {
    kind == expected
        && received == size
        && types
            .iter()
            .any(|entry| entry.kind == kind && entry.size == size)
}

/// The error of an answer that contradicts the request.
///
/// The code names the type that the flow expected.
fn wrong_type_error(expected: ItemType) -> ServerMsg {
    let code = match expected {
        ItemType::Text => ERR_NOT_TEXT,
        ItemType::Image => ERR_NOT_PNG,
    };
    ServerMsg::err(target_error(code))
}

/// Write one update of a relay to the client.
///
/// A get writes within the stall bound of one reply. A watch writes with
/// no bound, as the terminal flows do. A slow client then holds the
/// credit of the Target, and the provider keeps the newest item.
async fn put(
    writer: &mut OwnedWriteHalf,
    feed: Feed,
    body: &ClipboardUpdate,
) -> Result<(), CodecError> {
    let msg = update(body)?;
    match feed {
        Feed::Get(_) => timed_write_msg(writer, &msg).await,
        Feed::Watch { .. } => write_msg(writer, &msg).await,
    }
}

/// The final of an error code of the Target.
///
/// The end code of a revoke gives `no_grant`.
fn end_error(code: &str) -> ServerMsg {
    if code == clip_msg::END_GRANT_REVOKED {
        return ServerMsg::err(IpcError::simple(ERR_NO_GRANT, "error-no-grant"));
    }
    ServerMsg::err(target_error(code))
}

/// Relay the items of the Target to the client.
///
/// The credit of each body goes back after the client took its update,
/// so a slow client slows the Target. An end that contradicts the
/// request or the header breaks the protocol. The final then carries
/// the typed error of the expected type.
///
/// A get ends after its one item. A watch goes on with the next header.
/// `gone` ends the wait of a watch for its next item.
async fn relay(
    handle: &mut StreamHandle,
    writer: &mut OwnedWriteHalf,
    feed: Feed,
    mut gone: Option<&mut tokio::task::JoinHandle<()>>,
) -> Result<Relayed, CodecError> {
    let watch = matches!(feed, Feed::Watch { .. });
    let mut step = GetStep::Header;
    loop {
        let body = match step {
            GetStep::Header => match next_header_body(handle, gone.as_deref_mut()).await {
                Ok(body) => body,
                Err(ended) => return Ok(ended),
            },
            GetStep::Data { .. } => next_target_body(handle).await,
        };
        let Some(body) = body else {
            return Ok(match feed {
                Feed::Get(_) => Relayed::Final(exec_session_lost()),
                Feed::Watch { .. } => Relayed::Closed,
            });
        };
        let Ok(message) = clip_msg::decode(&body) else {
            handle.report_violation().await;
            return Ok(Relayed::Final(exec_session_lost()));
        };
        let next = match (step, message) {
            (GetStep::Header, ClipMsg::Error { code }) => {
                return Ok(Relayed::Final(end_error(&code)));
            }
            (GetStep::Header, ClipMsg::ClipSkip { code })
                if watch && code == ERR_CLIPBOARD_BUSY =>
            {
                put(writer, feed, &ClipboardUpdate::Skip { code }).await?;
                GetStep::Header
            }
            (
                GetStep::Header,
                ClipMsg::ClipItem {
                    seq,
                    origin,
                    types,
                    concealed,
                    transient,
                },
            ) => {
                if !feed.in_order(&types) {
                    handle.report_violation().await;
                    return Ok(Relayed::Final(exec_session_lost()));
                }
                let item = ClipboardUpdate::Item {
                    seq,
                    origin: ipc_origin(origin),
                    types: ipc_types(&types),
                    concealed,
                    transient,
                };
                put(writer, feed, &item).await?;
                if feed.hidden(concealed, transient) {
                    GetStep::Header
                } else {
                    GetStep::Data {
                        kinds: feed.kinds(&types),
                        types,
                        received: 0,
                    }
                }
            }
            (
                GetStep::Data {
                    types,
                    kinds,
                    received,
                },
                ClipMsg::Chunk { data },
            ) => {
                let received = received.saturating_add(len_u64(data.len()));
                if types.iter().all(|entry| received > entry.size) {
                    handle.report_violation().await;
                    return Ok(Relayed::Final(wrong_type_error(first_kind(&kinds))));
                }
                put(writer, feed, &ClipboardUpdate::Chunk { data }).await?;
                GetStep::Data {
                    types,
                    kinds,
                    received,
                }
            }
            (
                GetStep::Data {
                    types,
                    mut kinds,
                    received,
                },
                ClipMsg::ClipEnd {
                    kind: Some(kind),
                    size: Some(size),
                    sha256,
                },
            ) => {
                let expected = first_kind(&kinds);
                if !end_fits(expected, &types, kind, size, received) {
                    handle.report_violation().await;
                    return Ok(Relayed::Final(wrong_type_error(expected)));
                }
                let end = ClipboardUpdate::End {
                    kind: kind.as_word().to_string(),
                    size,
                    sha256,
                };
                put(writer, feed, &end).await?;
                kinds.remove(0);
                if !kinds.is_empty() {
                    GetStep::Data {
                        types,
                        kinds,
                        received: 0,
                    }
                } else if let Feed::Get(_) = feed {
                    return Ok(Relayed::Final(ServerMsg::ok_empty()));
                } else {
                    GetStep::Header
                }
            }
            // A revoke can end a get or a watch at any step of an item.
            // The rest of the item never comes.
            (GetStep::Data { .. }, ClipMsg::Error { code })
                if code == clip_msg::END_GRANT_REVOKED =>
            {
                return Ok(Relayed::Final(end_error(&code)));
            }
            _ => {
                handle.report_violation().await;
                return Ok(Relayed::Final(exec_session_lost()));
            }
        };
        let _ = handle
            .grant_credit(u32::try_from(body.len()).unwrap_or(u32::MAX))
            .await;
        step = next;
    }
}

/// The type that the Target sends now.
///
/// A header with no type fails its check in the codec, so the list is
/// never empty. The text stands in for that case.
fn first_kind(kinds: &[ItemType]) -> ItemType {
    kinds.first().copied().unwrap_or(ItemType::Text)
}

/// Handle the `clipboard_set` command.
///
/// The flow opens one clipboard stream, sends the `ready` update to the
/// client, and sends `clip_set`. It relays each chunk input of the
/// client and the end input to the Target. The final carries the sequence of `clip_done`. The flow checks the inputs
/// against the declared size first, so a wrong client never breaks the
/// Session.
pub(crate) async fn handle_set_flow(
    daemon: &Arc<Daemon>,
    params: &[u8],
    mut reader: OwnedReadHalf,
    writer: &mut OwnedWriteHalf,
) -> Result<(), CodecError> {
    let Ok(params) = decode_body::<ClipboardSetParams>(params) else {
        return timed_write_msg(writer, &invalid_params()).await;
    };
    let Some(kind) = ItemType::from_word(&params.kind) else {
        return timed_write_msg(writer, &invalid_params()).await;
    };
    let request = ClipMsg::ClipSet {
        kind,
        size: params.size,
    };
    let Ok(request) = clip_msg::encode(&request) else {
        return timed_write_msg(writer, &invalid_params()).await;
    };
    let opened = open_capability_stream(
        daemon,
        &params.point,
        params.network.as_deref(),
        Capability::Clipboard,
    )
    .await;
    let mut handle = match opened {
        Ok((handle, _peer)) => handle,
        Err(reply) => return timed_write_msg(writer, &reply).await,
    };
    send_ready(writer).await?;
    if handle.send(request).await.is_err() {
        return timed_write_msg(writer, &exec_session_lost()).await;
    }
    let mut sent: u64 = 0;
    loop {
        let input = match read_msg::<ClientMsg>(&mut reader).await {
            Ok(ClientMsg::Input { body }) => decode_body::<ClipboardInput>(&body).ok(),
            // The client is gone. The Target writes nothing without the
            // end, and the stream closes.
            Ok(ClientMsg::Request { .. }) | Err(_) => {
                handle.close().await;
                return Ok(());
            }
        };
        let message = match input {
            Some(ClipboardInput::Chunk { data })
                if !data.is_empty()
                    && data.len() <= CLIPBOARD_CHUNK_LIMIT
                    && sent.saturating_add(len_u64(data.len())) <= params.size =>
            {
                sent = sent.saturating_add(len_u64(data.len()));
                ClipMsg::Chunk { data }
            }
            Some(ClipboardInput::End { sha256 })
                if sha256.len() == SHA256_LEN && sent == params.size =>
            {
                ClipMsg::ClipEnd {
                    kind: None,
                    size: None,
                    sha256,
                }
            }
            _ => {
                handle.close().await;
                return timed_write_msg(writer, &invalid_params()).await;
            }
        };
        let end = matches!(message, ClipMsg::ClipEnd { .. });
        let Ok(body) = clip_msg::encode(&message) else {
            handle.close().await;
            return timed_write_msg(writer, &invalid_params()).await;
        };
        if handle.send(body).await.is_err() {
            return timed_write_msg(writer, &exec_session_lost()).await;
        }
        if end {
            break;
        }
    }
    let reply = read_set_answer(&mut handle).await;
    handle.close().await;
    timed_write_msg(writer, &reply).await
}

/// Read the answer of the Target to a `clip_set`.
///
/// The end code of a revoke gives `no_grant`.
async fn read_set_answer(handle: &mut StreamHandle) -> ServerMsg {
    let Some(body) = next_target_body(handle).await else {
        return exec_session_lost();
    };
    let _ = handle
        .grant_credit(u32::try_from(body.len()).unwrap_or(u32::MAX))
        .await;
    match clip_msg::decode(&body) {
        Ok(ClipMsg::ClipDone { seq }) => match encode_body(&ClipboardSetResult { seq }) {
            Ok(result) => ServerMsg::ok_result(result),
            Err(_) => exec_session_lost(),
        },
        Ok(ClipMsg::Error { code }) => end_error(&code),
        Ok(_) | Err(_) => {
            handle.report_violation().await;
            exec_session_lost()
        }
    }
}

/// A length as a `u64`.
fn len_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{STREAM_CONTROL_DEPTH, STREAM_INBOUND_DEPTH, STREAM_OUTBOUND_DEPTH};
    use crate::{StreamReceiver, StreamSender};
    use std::time::Duration;

    /// One clipboard stream of the Target and the bodies that it puts on
    /// the Session.
    ///
    /// The answer also holds the control and event ends, so the stream
    /// stays open.
    fn clip_stream() -> (
        ClipHandle,
        tokio::sync::mpsc::Receiver<Vec<u8>>,
        tokio::sync::mpsc::Receiver<crate::StreamControl>,
        tokio::sync::mpsc::Sender<StreamEvent>,
    ) {
        let (data, bodies) = tokio::sync::mpsc::channel(STREAM_OUTBOUND_DEPTH);
        let (control, controls) = tokio::sync::mpsc::channel(STREAM_CONTROL_DEPTH);
        let (events, rx) = tokio::sync::mpsc::channel(STREAM_INBOUND_DEPTH);
        let handle = StreamHandle {
            id: 1,
            sender: StreamSender { data, control },
            receiver: StreamReceiver { rx },
        };
        (ClipHandle(handle), bodies, controls, events)
    }

    /// A revoke that comes while the hand-over of a body waits for room
    /// in the stream stops that body. The send began with the state not
    /// set. Only the check in the hand-over sees the revoke, after the
    /// wait for room.
    ///
    /// Falsification: let `send_unless_ended` of `ClipHandle` put the
    /// body in the stream without the hand-over. The late body then
    /// reaches the Session, and the case goes RED.
    #[tokio::test]
    async fn a_revoke_during_the_wait_for_room_stops_the_body() {
        const LATE: &[u8] = b"late";
        let (mut clip, mut bodies, _controls, _events) = clip_stream();
        for n in 0..STREAM_OUTBOUND_DEPTH {
            let filler = vec![u8::try_from(n).unwrap_or(u8::MAX)];
            clip.send(filler)
                .await
                .expect("the stream takes the filler");
        }
        let end = Arc::new(EndState::unset_for_test());
        let state = Arc::clone(&end);
        let sending =
            tokio::spawn(async move { clip.send_unless_ended(LATE.to_vec(), &state).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!sending.is_finished(), "the send waits for room");
        end.set_for_test();
        bodies.recv().await.expect("the first filler");
        let sent = tokio::time::timeout(Duration::from_secs(5), sending)
            .await
            .expect("the send ends")
            .expect("the send task ends");
        assert_eq!(sent, Ok(false), "the hand-over refuses the body");
        let rest: Vec<Vec<u8>> = std::iter::from_fn(|| bodies.try_recv().ok()).collect();
        assert_eq!(rest.len(), STREAM_OUTBOUND_DEPTH - 1, "the fillers alone");
        assert!(
            !rest.iter().any(|body| body == LATE),
            "the late body never reaches the Session"
        );
    }

    /// A body whose end state is not set passes the hand-over.
    #[tokio::test]
    async fn an_open_stream_hands_the_body_over() {
        let (mut clip, mut bodies, _controls, _events) = clip_stream();
        let end = EndState::unset_for_test();
        let sent = clip.send_unless_ended(b"body".to_vec(), &end).await;
        assert_eq!(sent, Ok(true));
        assert_eq!(bodies.try_recv().ok().as_deref(), Some(&b"body"[..]));
    }
}
