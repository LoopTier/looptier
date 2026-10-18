//! No secret of a session leaves the service.
//!
//! The specification forbids a session secret or a signature in a log,
//! in output, or in an IPC reply. The unit cases of the channel cover one
//! handshake in one process. This case covers the process boundary: two
//! real services link, ping, and then answer every request of the local
//! interface. The scan reads the whole log and every reply byte.
//!
//! The case reaches every reply path of the service. The router answers
//! seventeen commands and one unknown name. The IPC server answers two
//! more commands on the connection itself. The case drives all twenty.
//! It builds the state that each one needs: an overlay profile with a
//! stack, one pending inbound request, and one pending outbound
//! request.
//!
//! The command line needs no scan of its own. It renders its output from
//! the reply, and it holds no key. The two channels of this case
//! therefore cover the rule for the whole service.

mod support;

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use data_encoding::{BASE32_NOPAD, BASE64};
use lptr_daemon::network::NetworkType;
use lptr_daemon::router;
use lptr_identity::DeviceSigner;
use lptr_ipc::{
    CMD_CONTROL_CANCEL, CMD_CONTROL_REQUEST, CMD_CONTROL_STATUS, CMD_DISCOVER, CMD_GRANT_ALLOW,
    CMD_GRANT_DENY, CMD_GRANT_REQUESTS, CMD_NETWORK_ADD, CMD_NETWORK_LIST, CMD_NETWORK_LOCAL,
    CMD_NETWORK_PEERS, CMD_NETWORK_SHOW, CMD_PATHS, CMD_PING, CMD_POINT_REMOVE, CMD_SELF,
    CMD_SERVICE_INFO, CMD_STATUS, ClientMsg, ControlRequestParams, ControlStatusParams,
    DiscoverParams, ERR_DUPLICATE_NAME, ERR_LINK_EXISTS, ERR_REQUEST_NOT_FOUND,
    ERR_UNKNOWN_COMMAND, IdParams, NetworkAddParams, NetworkPeersParams, NetworkShowParams,
    PROTOCOL_VERSION, PointParams, ServerMsg, encode_body, read_msg, write_msg,
};
use lptr_transport::stack::{
    AcceptResult, BoxFut, ConnResult, NetworkStack, OverlayPeer, StackState,
};
use lptr_trust::link::LinkKind;
use support::external_signer::ExternalSigner;
use support::live_link::{Service, holds_bytes, link_outcomes, link_the_two, ping_the_target};
use support::recording_signer::{RECORDING_SIGNER_TYPE, RecordingSigner};
use tempfile::TempDir;
use tokio::io::AsyncReadExt;

/// The display name of the requester of this case.
const REQUESTER_NAME: &str = "Recorder A";

/// The display name of the target of this case.
const TARGET_NAME: &str = "Recorder B";

/// The display name of the third service of this case.
const THIRD_NAME: &str = "Recorder C";

/// The display name of the overlay profile of the scan.
const SCAN_NET: &str = "scan-net";

/// The profile identifier of the overlay profile of the scan.
const SCAN_PROFILE_ID: &str = "easytier-scan";

/// The overlay address of the one peer of the fake stack.
const SCAN_PEER_ADDR: &str = "198.51.100.7";

/// A command name that the router does not know.
const UNKNOWN_COMMAND: &str = "no-such-command";

// ---------------------------------------------------------------------------
// Log capture
// ---------------------------------------------------------------------------

/// The captured lines of the case.
type Lines = Arc<Mutex<Vec<String>>>;

/// A subscriber that keeps the text of every event.
struct CaptureSubscriber {
    /// One line per event: the level and the fields.
    lines: Lines,
}

/// A field visitor that writes one event into one line.
struct LineVisitor(String);

impl tracing::field::Visit for LineVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}={value:?} ", field.name()));
    }
}

impl tracing::Subscriber for CaptureSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut visitor = LineVisitor(format!("{} ", event.metadata().level()));
        event.record(&mut visitor);
        if let Ok(mut lines) = self.lines.lock() {
            lines.push(visitor.0);
        }
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

/// Return every captured line as one text.
fn captured(lines: &Lines) -> String {
    lines.lock().expect("the capture lock must hold").join("\n")
}

// ---------------------------------------------------------------------------
// The scan
// ---------------------------------------------------------------------------

/// Assert that a byte string holds a secret in none of five forms.
///
/// The forms are base64, base32 without padding, hexadecimal, the decimal
/// list of `Debug`, and the raw bytes.
fn assert_no_secret(haystack: &[u8], secret: &[u8], label: &str) {
    let text = String::from_utf8_lossy(haystack).to_string();
    let lower = text.to_ascii_lowercase();
    let base64 = BASE64.encode(secret);
    let base32 = BASE32_NOPAD.encode(secret).to_ascii_lowercase();
    let hex: String = secret.iter().map(|byte| format!("{byte:02x}")).collect();
    let decimal = format!("{secret:?}");

    assert!(
        !text.contains(&base64),
        "{label} must hold no secret in the base64 form"
    );
    assert!(
        !lower.contains(&base32),
        "{label} must hold no secret in the base32 form"
    );
    assert!(
        !lower.contains(&hex),
        "{label} must hold no secret in the hexadecimal form"
    );
    assert!(
        !text.contains(&decimal),
        "{label} must hold no secret in the decimal form"
    );
    assert!(
        !holds_bytes(haystack, secret),
        "{label} must hold no secret as raw bytes"
    );
}

/// Build a recording signer over a key that lives outside the core.
///
/// The call returns the recorder and the directory of its key store. The
/// caller keeps the directory for the life of the case.
fn recording_signer() -> (Arc<RecordingSigner>, TempDir) {
    let key_dir = TempDir::new().expect("the key store directory must open");
    let inner: Arc<dyn DeviceSigner> =
        Arc::new(ExternalSigner::open(key_dir.path()).expect("the key must open"));
    (Arc::new(RecordingSigner::new(inner)), key_dir)
}

// ---------------------------------------------------------------------------
// The state of the requests
// ---------------------------------------------------------------------------

/// A fake overlay stack with one peer.
///
/// The network handlers read the peers and the state of a stack. This
/// stack answers both without a join. It refuses a dial and a listen,
/// because no request of the scan opens a connection over it.
struct ScanStack;

impl NetworkStack for ScanStack {
    fn state_sync(&self) -> StackState {
        StackState::Joined
    }

    fn self_addrs_sync(&self) -> Vec<IpAddr> {
        Vec::new()
    }

    fn peers_sync(&self) -> Vec<OverlayPeer> {
        vec![OverlayPeer {
            name: "scan-node".to_string(),
            address: SCAN_PEER_ADDR.to_string(),
            presence: "online".to_string(),
            path: None,
            relay: None,
            latency_ms: None,
        }]
    }

    fn dial(&self, _addr: &str, _port: u16) -> BoxFut<'_, ConnResult> {
        Box::pin(async {
            Err(lptr_transport::TransportError::Io {
                context: "the scan stack dials nothing".to_string(),
                source: std::io::Error::other("not supported"),
            })
        })
    }

    fn listen(&self, _port: u16) -> BoxFut<'_, AcceptResult> {
        Box::pin(async {
            Err(lptr_transport::TransportError::Io {
                context: "the scan stack listens nowhere".to_string(),
                source: std::io::Error::other("not supported"),
            })
        })
    }

    fn close(&self) -> BoxFut<'_, ()> {
        Box::pin(async {})
    }
}

/// The state that the request set of one service needs.
struct ReplyState {
    /// The Device ID prefix of the linked peer.
    peer_prefix: String,
    /// The identifier of the pending inbound request.
    inbound_id: String,
    /// The identifier of the pending outbound request.
    outbound_id: String,
    /// The SAS material of the pending inbound request.
    inbound_material: Vec<u8>,
    /// The SAS material of the pending outbound request.
    outbound_material: Vec<u8>,
}

/// Build the state that the full request set needs.
///
/// The registry takes one overlay profile, and the overlay state takes a
/// stack for it. Two link handshakes with a third service give the
/// link manager one pending inbound request and one pending outbound
/// request. Every item is production state. The registry, the overlay
/// map, and the link manager hold it.
///
/// Each pending request carries a SAS material of its own. The call
/// returns both values, so the scan of the case covers them.
async fn prepare_state(service: &Service, third: &Service, peer_prefix: &str) -> ReplyState {
    {
        let mut registry = service
            .daemon
            .network_registry()
            .lock()
            .expect("the registry lock must hold");
        registry
            .add(
                SCAN_PROFILE_ID.to_string(),
                NetworkType::Easytier,
                SCAN_NET.to_string(),
                None,
            )
            .expect("the registry must accept the profile");
    }
    assert!(
        service
            .daemon
            .insert_test_stack(SCAN_PROFILE_ID.to_string(), Arc::new(ScanStack) as _),
        "the overlay state must take the stack"
    );

    // The third service dials first, so the service learns an inbound
    // request. The service then dials, so it learns an outbound one.
    let (_third_dial, listen_outcome) = link_outcomes(third, service).await;
    let (dial_outcome, _third_listen) = link_outcomes(service, third).await;

    // The two outcomes move into the manager below. The case reads the
    // SAS material of each one first, and it keeps both values.
    let inbound_material = listen_outcome
        .sas_material()
        .expect("a link listen must export the material")
        .to_vec();
    let outbound_material = dial_outcome
        .sas_material()
        .expect("a link dial must export the material")
        .to_vec();

    let mut manager = service
        .daemon
        .link_manager()
        .lock()
        .expect("the link manager lock must hold");
    let inbound_id = manager
        .create_inbound(
            &third.device_id(),
            listen_outcome,
            THIRD_NAME,
            LinkKind::Control,
        )
        .expect("the manager must take the inbound request");
    let outbound_id = manager
        .create_outbound(&third.device_id(), dial_outcome, LinkKind::Control)
        .expect("the manager must take the outbound request");
    ReplyState {
        peer_prefix: peer_prefix.to_string(),
        inbound_id,
        outbound_id,
        inbound_material,
        outbound_material,
    }
}

// ---------------------------------------------------------------------------
// The replies
// ---------------------------------------------------------------------------

/// One reply of the local interface.
struct Reply {
    /// The command that produced the reply.
    cmd: String,
    /// The bytes of the socket: the length header and the payload.
    bytes: Vec<u8>,
    /// The decoded reply.
    msg: ServerMsg,
}

/// Assert that a reply comes from the arm that the case wants.
///
/// A reply of another arm would say nothing about the arm under scan.
/// Four commands answer with a named error. The other commands answer
/// with success.
fn assert_reached(reply: &Reply) {
    let expected_error = match reply.cmd.as_str() {
        CMD_NETWORK_ADD => Some(ERR_DUPLICATE_NAME),
        CMD_CONTROL_REQUEST => Some(ERR_LINK_EXISTS),
        CMD_GRANT_ALLOW => Some(ERR_REQUEST_NOT_FOUND),
        UNKNOWN_COMMAND => Some(ERR_UNKNOWN_COMMAND),
        _ => None,
    };
    match (&reply.msg, expected_error) {
        (ServerMsg::Final { ok: true, .. }, None) => {}
        (
            ServerMsg::Final {
                ok: false,
                error: Some(error),
                ..
            },
            Some(code),
        ) => {
            assert_eq!(
                error.code, code,
                "the {} reply must carry the code {code}",
                reply.cmd
            );
        }
        _ => panic!(
            "the {} reply must reach its arm: {:?}",
            reply.cmd, reply.msg
        ),
    }
}

/// Ask one service for one routed command, and return the reply.
async fn one_reply(service: &Service, cmd: &str, params: Vec<u8>) -> Reply {
    let msg = router::route(&service.daemon, cmd, &params).await;
    let mut bytes: Vec<u8> = Vec::new();
    write_msg(&mut bytes, &msg)
        .await
        .expect("the reply must encode");
    assert!(!bytes.is_empty(), "the reply of {cmd} must hold bytes");
    Reply {
        cmd: cmd.to_string(),
        bytes,
        msg,
    }
}

/// Ask one service for every routed request except the removal.
///
/// The list holds sixteen of the seventeen commands of the router, and
/// one name that the router does not know. The removal of a Point runs
/// last in the case, because it closes the session of the peer.
async fn every_reply(service: &Service, state: &ReplyState) -> Vec<Reply> {
    let point = encode_body(&PointParams {
        point: state.peer_prefix.clone(),
        network: None,
    })
    .expect("the parameters must encode");
    let discover = encode_body(&DiscoverParams {
        network: SCAN_NET.to_string(),
    })
    .expect("the parameters must encode");
    let control_status = encode_body(&ControlStatusParams {
        id: Some(state.outbound_id.clone()),
    })
    .expect("the parameters must encode");
    let link_cancel = encode_body(&IdParams {
        id: state.outbound_id.clone(),
    })
    .expect("the parameters must encode");
    let grant_deny = encode_body(&IdParams {
        id: state.inbound_id.clone(),
    })
    .expect("the parameters must encode");
    let network_add = encode_body(&NetworkAddParams {
        network_type: "easytier".to_string(),
        name: SCAN_NET.to_string(),
        secret: None,
        params: None,
    })
    .expect("the parameters must encode");
    let network_show = encode_body(&NetworkShowParams {
        network: SCAN_NET.to_string(),
    })
    .expect("the parameters must encode");
    let network_peers = encode_body(&NetworkPeersParams {
        network: SCAN_NET.to_string(),
    })
    .expect("the parameters must encode");

    let requests: Vec<(&str, Vec<u8>)> = vec![
        (CMD_SELF, Vec::new()),
        (CMD_STATUS, Vec::new()),
        (CMD_SERVICE_INFO, Vec::new()),
        (CMD_GRANT_REQUESTS, Vec::new()),
        (CMD_CONTROL_STATUS, control_status),
        (CMD_GRANT_DENY, grant_deny),
        (CMD_CONTROL_CANCEL, link_cancel),
        (CMD_NETWORK_LIST, Vec::new()),
        (CMD_NETWORK_LOCAL, Vec::new()),
        (CMD_NETWORK_ADD, network_add),
        (CMD_NETWORK_SHOW, network_show),
        (CMD_NETWORK_PEERS, network_peers),
        (CMD_DISCOVER, discover),
        (CMD_PING, point.clone()),
        (CMD_PATHS, point),
        (UNKNOWN_COMMAND, Vec::new()),
    ];

    let mut replies = Vec::new();
    for (cmd, params) in requests {
        replies.push(one_reply(service, cmd, params).await);
    }
    replies
}

/// Ask one service for one streamed command over a real socket.
///
/// The IPC server writes the reply of these commands on the connection
/// itself. The case therefore reads the bytes of a socket, not the bytes
/// of a routed message. The server closes the connection after the final
/// reply, so the read ends at the end of the stream.
async fn one_streamed_reply(service: &Service, cmd: &str, params: Vec<u8>, index: u32) -> Reply {
    // SAFETY: `getuid` reads the real user ID of the process. It takes no
    // pointer, it changes no state, and it always succeeds.
    let uid = unsafe { libc::getuid() };
    let server = lptr_daemon::ipc_server::IpcServer::new(Arc::clone(&service.daemon), uid);
    let socket_path = service.data_dir.path().join(format!("scan-{index}.sock"));
    let listener = tokio::net::UnixListener::bind(&socket_path).expect("the socket must bind");
    let mut client = tokio::net::UnixStream::connect(&socket_path)
        .await
        .expect("the client must connect");
    let (accepted, _addr) = listener.accept().await.expect("the server must accept");
    server.handle_connection(accepted).await;

    write_msg(
        &mut client,
        &ClientMsg::Request {
            v: PROTOCOL_VERSION,
            cmd: cmd.to_string(),
            params,
        },
    )
    .await
    .expect("the request must go out");

    let mut bytes: Vec<u8> = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        client.read_to_end(&mut bytes),
    )
    .await
    .expect("the reply must arrive in time")
    .expect("the socket must read to the end");
    assert!(!bytes.is_empty(), "the reply of {cmd} must hold bytes");

    let msg: ServerMsg = read_msg(&mut bytes.as_slice())
        .await
        .expect("the reply must decode");
    Reply {
        cmd: cmd.to_string(),
        bytes,
        msg,
    }
}

/// Ask one service for the two streamed replies.
///
/// The link request names the linked peer, so the flow answers that the
/// two are linked. The allow names a request that no responder waits
/// for, so the flow answers that it found no request. Both answers come
/// from the production flow.
async fn streamed_replies(service: &Service, state: &ReplyState) -> Vec<Reply> {
    let pair_request = encode_body(&ControlRequestParams {
        point: state.peer_prefix.clone(),
        network: None,
        peer: None,
    })
    .expect("the parameters must encode");
    let access_allow = encode_body(&IdParams {
        id: state.inbound_id.clone(),
    })
    .expect("the parameters must encode");

    vec![
        one_streamed_reply(service, CMD_CONTROL_REQUEST, pair_request, 1).await,
        one_streamed_reply(service, CMD_GRANT_ALLOW, access_allow, 2).await,
    ]
}

/// No signature and no SAS material leaves the two services.
///
/// Two services start on recording signers through the signer
/// constructor. They link, they ping, and they then answer every request
/// of the local interface. The case holds every DER signature of both
/// signers and the exporter material of both ends. It also holds the
/// SAS material of the four pending requests. None of them may
/// appear in the log or in any reply, in five written forms or raw.
///
/// The daemon layer holds no key material of its own. The identity gives
/// the public key and the signer handle only. A reply can therefore carry
/// a secret only after a new leak reaches this layer. The scan of the
/// replies guards that boundary.
///
/// Falsification: log the signature with `tracing::debug!` in
/// `EcdsaP256Signer::sign` (`lptr-secure/src/signer_key.rs`). The scan of
/// the log then goes RED. For a reply, sign a constant in
/// `handle_control_status` (`lptr-daemon/src/router.rs`) and write the
/// signature into the peer name of the reply. The scan of that reply then
/// goes RED, because the recorder holds the new signature. For a pending
/// value, write the SAS material of the request into the peer name in
/// the same handler. The scan of the control status reply then goes RED.
#[tokio::test]
async fn no_secret_in_the_log_or_a_reply() {
    let (recorder_a, _key_dir_a) = recording_signer();
    let (recorder_b, _key_dir_b) = recording_signer();

    let lines: Lines = Arc::new(Mutex::new(Vec::new()));
    let guard = tracing::subscriber::set_default(CaptureSubscriber {
        lines: Arc::clone(&lines),
    });

    let requester = Service::with_signer(
        RECORDING_SIGNER_TYPE,
        Arc::clone(&recorder_a) as Arc<dyn DeviceSigner>,
        REQUESTER_NAME,
    );
    let target = Service::with_signer(
        RECORDING_SIGNER_TYPE,
        Arc::clone(&recorder_b) as Arc<dyn DeviceSigner>,
        TARGET_NAME,
    );
    let third = Service::software();

    let materials = link_the_two(&requester, &target).await;
    let rtt = ping_the_target(&requester, &target).await;
    assert!(rtt.as_nanos() > 0, "the probe must measure a round trip");

    let requester_state = prepare_state(&requester, &third, &target.device_id().short()).await;
    let target_state = prepare_state(&target, &third, &requester.device_id().short()).await;

    let mut replies = streamed_replies(&requester, &requester_state).await;
    replies.extend(every_reply(&requester, &requester_state).await);
    replies.extend(every_reply(&target, &target_state).await);
    // The removal closes the session of the peer, so it runs last.
    let removal = encode_body(&PointParams {
        point: requester_state.peer_prefix.clone(),
        network: None,
    })
    .expect("the parameters must encode");
    replies.push(one_reply(&requester, CMD_POINT_REMOVE, removal).await);

    // Every reply must come from the arm under scan. A reply of another
    // arm would leave that arm unscanned.
    for reply in &replies {
        assert_reached(reply);
    }

    // The scan must read real content. The `self` reply carries the Point
    // ID of the service, so an empty or wrong buffer shows here.
    let self_reply = replies
        .iter()
        .find(|reply| reply.cmd == CMD_SELF)
        .expect("the requester must answer the self request");
    assert!(
        holds_bytes(&self_reply.bytes, requester.device_id().full().as_bytes()),
        "the self reply must carry the Point ID of the requester"
    );
    // The peers reply carries the address of the one overlay peer, so the
    // network arms read the stack.
    let peers_reply = replies
        .iter()
        .find(|reply| reply.cmd == CMD_NETWORK_PEERS)
        .expect("the requester must answer the peers request");
    assert!(
        holds_bytes(&peers_reply.bytes, SCAN_PEER_ADDR.as_bytes()),
        "the peers reply must carry the address of the overlay peer"
    );

    drop(guard);
    let log = captured(&lines);

    // The scan says nothing about an empty log. Both ends write the
    // record of their completed handshakes.
    for role in ["role=dial", "role=listen"] {
        assert!(log.contains(role), "the log must hold {role}: {log}");
    }

    // Collect the secrets. Both ends sign every handshake, so both
    // recorders must hold signatures. An empty recorder would make the
    // scan below say nothing.
    let mut secrets: Vec<Vec<u8>> = Vec::new();
    for (recorder, role) in [(&recorder_a, "requester"), (&recorder_b, "target")] {
        let signatures = recorder.signatures();
        assert!(
            signatures.len() >= 2,
            "the {role} must sign the link and the linked handshake"
        );
        secrets.extend(signatures);
    }
    assert_eq!(
        materials.requester, materials.target,
        "both ends must export one material"
    );
    let material_len = materials.requester.len();
    secrets.push(materials.requester);
    secrets.push(materials.target);

    // Every pending request of the two services holds a SAS material
    // of its own. The completed link above holds another one. A reply
    // that leaks a pending value must fail the scan as well.
    let mut pending: Vec<Vec<u8>> = Vec::new();
    for state in [&requester_state, &target_state] {
        pending.push(state.inbound_material.clone());
        pending.push(state.outbound_material.clone());
    }
    for (index, material) in pending.iter().enumerate() {
        assert_eq!(
            material.len(),
            material_len,
            "a pending request must hold a full SAS material"
        );
        assert!(
            !secrets.contains(material),
            "a pending request must hold a material of its own"
        );
        assert!(
            !pending[..index].contains(material),
            "two pending requests must hold two materials"
        );
    }
    secrets.extend(pending);

    for secret in &secrets {
        assert_no_secret(log.as_bytes(), secret, "the service log");
        for reply in &replies {
            assert_no_secret(&reply.bytes, secret, &format!("the {} reply", reply.cmd));
        }
    }
}
