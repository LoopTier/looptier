//! The clipboard capability of the Service.
//!
//! The Target side gives each admitted `clipboard` stream to the
//! provider of `lptr-cap-clipboard`. The Controller side serves the IPC
//! commands `clipboard_get` and `clipboard_set`. Each command opens one
//! `clipboard` stream on the path of a terminal command: the dial gate of
//! the Point, the Session settle, and the gate of the Target.

use crate::ipc_server::{
    exec_session_lost, open_capability_stream, peer_code_detail, timed_write_msg,
};
use crate::{Capability, Daemon, Provider, StreamEvent, StreamHandle};
use lptr_cap_clipboard::clip_msg::{self, ClipMsg, ItemType, Origin, SHA256_LEN, TypeSize, Want};
use lptr_cap_clipboard::{ClipStream, ClipboardService, Inbound, Peer, Resolver, StreamGone};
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

/// The longest wait for the check of a closed watch.
///
/// The check opens one new clipboard stream. A refusal within this time
/// names the end of the watch.
const WATCH_END_CHECK: std::time::Duration = std::time::Duration::from_secs(4);

/// Handle the `clipboard_watch` command with its streaming reply.
///
/// The flow opens one clipboard stream, sends the `ready` update to the
/// client, and sends `clip_watch`. It relays each item of the Target as
/// updates, until the client closes the connection. The client checks
/// the hash of each item.
///
/// A revoke of the grant closes the stream with no message. When the
/// stream closes, the flow therefore checks the gate once, and a
/// `no_grant` refusal names the end. Else the Session was lost. The flow
/// never resumes the watch.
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
        Relayed::Final(reply) => timed_write_msg(writer, &reply).await,
        Relayed::Closed => {
            let reply = watch_end(daemon, &params).await;
            timed_write_msg(writer, &reply).await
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

/// The final of a watch whose stream closed.
///
/// The flow opens one new clipboard stream and closes it at once. A
/// `no_grant` refusal, or a refusal of this Point at the handshake,
/// names the revoke. Every other outcome reports the lost Session.
async fn watch_end(daemon: &Arc<Daemon>, params: &ClipboardWatchParams) -> ServerMsg {
    let check = open_capability_stream(
        daemon,
        &params.point,
        params.network.as_deref(),
        Capability::Clipboard,
    );
    match tokio::time::timeout(WATCH_END_CHECK, check).await {
        Ok(Err(reply)) if final_code(&reply) == Some(ERR_NO_GRANT) => reply,
        // The revoke drops a record that holds no link. The Target then
        // refuses the Point at the handshake: its grant is gone too.
        Ok(Err(reply)) if final_code(&reply) == Some(ERR_PEER_REJECTED) => {
            ServerMsg::err(IpcError::simple(ERR_NO_GRANT, "error-no-grant"))
        }
        Ok(Ok((handle, _peer))) => {
            handle.close().await;
            exec_session_lost()
        }
        Ok(Err(_)) | Err(_) => exec_session_lost(),
    }
}

/// The error code of a final.
fn final_code(reply: &ServerMsg) -> Option<&str> {
    match reply {
        ServerMsg::Final {
            error: Some(error), ..
        } => Some(error.code.as_str()),
        _ => None,
    }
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
    /// The wanted type of each item: a watch takes text first.
    fn want(self) -> Want {
        match self {
            Feed::Get(want) => want,
            Feed::Watch { .. } => Want::Any,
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
    /// A chunk or the end comes next: the types of the header and the
    /// bytes so far.
    Data(Vec<TypeSize>, u64),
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

/// Check the end of an item against the request and the header.
///
/// The end must name the selected type, which the header lists with
/// the size of the end. The bytes of the chunks must meet that size.
fn end_fits(want: Want, types: &[TypeSize], kind: ItemType, size: u64, received: u64) -> bool {
    kind == selected_type(want, types)
        && received == size
        && types
            .iter()
            .any(|entry| entry.kind == kind && entry.size == size)
}

/// The error of an answer that contradicts the request.
///
/// The code names the type that the request selected.
fn wrong_type_error(want: Want, types: &[TypeSize]) -> ServerMsg {
    let code = match selected_type(want, types) {
        ItemType::Text => ERR_NOT_TEXT,
        ItemType::Image => ERR_NOT_PNG,
    };
    ServerMsg::err(target_error(code))
}

/// Relay the items of the Target to the client.
///
/// The credit of each body goes back after the client took its update,
/// so a slow client slows the Target. An end that contradicts the
/// request or the header breaks the protocol. The final then carries
/// the typed error of the wanted type.
///
/// A get ends after its one item. A watch goes on with the next header.
/// `gone` ends the wait of a watch for its next item.
async fn relay(
    handle: &mut StreamHandle,
    writer: &mut OwnedWriteHalf,
    feed: Feed,
    mut gone: Option<&mut tokio::task::JoinHandle<()>>,
) -> Result<Relayed, CodecError> {
    let want = feed.want();
    let mut step = GetStep::Header;
    loop {
        let body = match step {
            GetStep::Header => match next_header_body(handle, gone.as_deref_mut()).await {
                Ok(body) => body,
                Err(ended) => return Ok(ended),
            },
            GetStep::Data(..) => next_target_body(handle).await,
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
                return Ok(Relayed::Final(ServerMsg::err(target_error(&code))));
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
                let item = ClipboardUpdate::Item {
                    seq,
                    origin: ipc_origin(origin),
                    types: ipc_types(&types),
                    concealed,
                    transient,
                };
                timed_write_msg(writer, &update(&item)?).await?;
                if feed.hidden(concealed, transient) {
                    GetStep::Header
                } else {
                    GetStep::Data(types, 0)
                }
            }
            (GetStep::Data(types, received), ClipMsg::Chunk { data }) => {
                let received = received.saturating_add(len_u64(data.len()));
                if types.iter().all(|entry| received > entry.size) {
                    handle.report_violation().await;
                    return Ok(Relayed::Final(wrong_type_error(want, &types)));
                }
                timed_write_msg(writer, &update(&ClipboardUpdate::Chunk { data })?).await?;
                GetStep::Data(types, received)
            }
            (
                GetStep::Data(types, received),
                ClipMsg::ClipEnd {
                    kind: Some(kind),
                    size: Some(size),
                    sha256,
                },
            ) => {
                if !end_fits(want, &types, kind, size, received) {
                    handle.report_violation().await;
                    return Ok(Relayed::Final(wrong_type_error(want, &types)));
                }
                let end = ClipboardUpdate::End {
                    kind: kind.as_word().to_string(),
                    size,
                    sha256,
                };
                timed_write_msg(writer, &update(&end)?).await?;
                if let Feed::Get(_) = feed {
                    return Ok(Relayed::Final(ServerMsg::ok_empty()));
                }
                GetStep::Header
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
        Ok(ClipMsg::Error { code }) => ServerMsg::err(target_error(&code)),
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
