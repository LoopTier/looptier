//! IPC tests for the error mapping of the link dial.
//!
//! The link request dials over an overlay stack. The stack of these tests
//! dials a local TCP stub, so the flow runs through the real IPC server
//! and the real handshake.

mod common;

use common::{Party, accept_as, accept_as_refusing_late, set_reset_on_close};
use lptr_daemon::Daemon;
use lptr_daemon::network::NetworkType;
use lptr_ipc::{
    CMD_CONTROL_REQUEST, CMD_GRANT_ALLOW, ClientMsg, ControlRequestParams, ERR_REQUEST_NOT_FOUND,
    IdParams, PROTOCOL_VERSION, ServerMsg, encode_body, read_msg, write_msg,
};
use lptr_transport::stack::{
    AcceptResult, BoxFut, ConnResult, NetworkStack, OverlayPeer, StackState,
};
use lptr_trust::link::{LinkKind, RequestState};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// The overlay address of the one fake peer.
const PEER_ADDR: &str = "198.51.100.2";

/// The overlay network name of the fixture.
const NET_NAME: &str = "dial-net";

/// A fake overlay stack that dials one local TCP port.
struct LoopbackStack {
    /// The port of the stub listener.
    port: u16,
}

impl NetworkStack for LoopbackStack {
    fn state_sync(&self) -> StackState {
        StackState::Joined
    }

    fn self_addrs_sync(&self) -> Vec<IpAddr> {
        Vec::new()
    }

    fn peers_sync(&self) -> Vec<OverlayPeer> {
        vec![OverlayPeer {
            name: "node".to_string(),
            address: PEER_ADDR.to_string(),
            presence: "online".to_string(),
            path: None,
            relay: None,
            latency_ms: None,
        }]
    }

    fn dial(&self, _addr: &str, _port: u16) -> BoxFut<'_, ConnResult> {
        let port = self.port;
        Box::pin(async move {
            match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                Ok(stream) => Ok(Box::new(stream) as Box<dyn lptr_transport::Connection>),
                Err(source) => Err(lptr_transport::TransportError::Io {
                    context: "fake overlay dial".to_string(),
                    source,
                }),
            }
        })
    }

    fn listen(&self, _port: u16) -> BoxFut<'_, AcceptResult> {
        Box::pin(async {
            Err(lptr_transport::TransportError::Io {
                context: "fake overlay listen".to_string(),
                source: std::io::Error::other("not supported"),
            })
        })
    }

    fn close(&self) -> BoxFut<'_, ()> {
        Box::pin(async {})
    }
}

/// Run one overlay link request through the IPC server.
///
/// The stack of the daemon dials the given local port. The function
/// returns the final reply. The directory keeps the data of the daemon
/// alive for the assertions.
async fn link_request_over_ipc(port: u16) -> (ServerMsg, tempfile::TempDir) {
    let tmp = tempfile::TempDir::new().unwrap();
    let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());

    let profile_id = "overlay-link".to_string();
    {
        let mut reg = daemon.network_registry().lock().unwrap();
        reg.add(
            profile_id.clone(),
            NetworkType::Easytier,
            NET_NAME.to_string(),
            None,
        )
        .expect("the registry must accept the profile");
    }
    assert!(
        daemon.insert_test_stack(profile_id, Arc::new(LoopbackStack { port }) as _),
        "insert_test_stack must succeed"
    );

    // Drive the request through the real IPC server.
    let my_uid = unsafe { libc::getuid() };
    let server = lptr_daemon::ipc_server::IpcServer::new(Arc::clone(&daemon), my_uid);
    let sock_path = tmp.path().join("link.sock");
    let listener = tokio::net::UnixListener::bind(&sock_path).expect("bind");
    let mut client = tokio::net::UnixStream::connect(&sock_path)
        .await
        .expect("connect");
    let (accepted, _) = listener.accept().await.expect("accept");
    server.handle_connection(accepted).await;

    let params = encode_body(&ControlRequestParams {
        point: "aaaaaaaa".to_string(),
        network: Some(NET_NAME.to_string()),
        peer: Some(PEER_ADDR.to_string()),
    })
    .expect("the params must encode");
    write_msg(
        &mut client,
        &ClientMsg::Request {
            v: PROTOCOL_VERSION,
            cmd: CMD_CONTROL_REQUEST.to_string(),
            params,
        },
    )
    .await
    .expect("the request must go out");

    loop {
        let msg: ServerMsg = tokio::time::timeout(Duration::from_secs(20), read_msg(&mut client))
            .await
            .expect("the reply must arrive in time")
            .expect("the reply must decode");
        if matches!(msg, ServerMsg::Final { .. }) {
            return (msg, tmp);
        }
    }
}

/// Check the error code and the message key of a final reply.
fn assert_error(reply: ServerMsg, code: &str, key: &str) {
    match reply {
        ServerMsg::Final {
            ok: false,
            error: Some(e),
            ..
        } => {
            assert_eq!(e.code, code, "error code must be {code}, got: {}", e.code);
            assert_eq!(e.key, key, "message key must be {key}, got: {}", e.key);
        }
        other => panic!("expected an error final, got: {other:?}"),
    }
}

/// A link dial to a closed listener reports the dial failure.
///
/// A listener of the retired protocol version reads the preamble and
/// closes the connection before any TLS byte. The link dial must
/// report that close the way the linked dial does.
///
/// Falsification: restore the local error map at the overlay connect site
/// in `ipc_server.rs`. The reply then carries `handshake_error` with the
/// handshake key, and the assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_dial_to_a_closed_listener_reports_the_dial_failure() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let stub = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut preamble = [0u8; lptr_proto::PREAMBLE_LEN];
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut preamble)
            .await
            .expect("the preamble must arrive");
        drop(stream);
    });

    let (reply, _tmp) = link_request_over_ipc(port).await;
    stub.await.expect("the stub listener must finish");
    assert_error(reply, lptr_ipc::ERR_DIAL_FAILED, "error-dial-failed");
}

/// A refused link dial reports the peer refusal.
///
/// The listener knows no key and keeps its link gate closed. The
/// dialer meets the `access_denied` alert, so the user reads the refusal
/// with its own message key.
///
/// Falsification: map the refusal to `handshake_error` at the overlay
/// connect site, or drop the refusal arm of `trust_error_to_ipc`. The
/// assertion then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_link_dial_over_ipc_names_the_peer() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let stub = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let party = Party::new();
        let result = accept_as_refusing_late(stream, &party, Duration::ZERO).await;
        assert!(result.is_err(), "the listener must refuse the dialer");
    });

    let (reply, _tmp) = link_request_over_ipc(port).await;
    stub.await.expect("the stub listener must finish");
    assert_error(reply, lptr_ipc::ERR_PEER_REJECTED, "error-peer-rejected");
}

/// Run one link dial against a listener that admits and then ends the
/// connection.
///
/// The listener opens its link gate, so it admits every dialer. It
/// sends no frame. With `reset` the socket answers with a TCP reset;
/// without it the socket closes. The function returns the final reply.
async fn link_request_to_an_ending_listener(reset: bool) -> ServerMsg {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let stub = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        if reset {
            set_reset_on_close(&stream);
        }
        let party = Party::new();
        let held = accept_as(stream, &party, Vec::new(), true)
            .await
            .expect("the listener must admit the dialer");
        // End the connection with no alert and no frame.
        drop(held);
    });

    let (reply, _tmp) = link_request_over_ipc(port).await;
    stub.await.expect("the stub listener must finish");
    reply
}

/// An admitted peer that closes before its frame ends the dial.
///
/// The listener admits the dialer and then drops the connection. No
/// `access_denied` alert arrives and no frame arrives. The user reads a
/// failed dial, never an internal fault.
///
/// Falsification: map the failure of `send_first_frame` and of the first
/// read back to `TrustError::Io` in `wire.rs`. The reply then carries
/// `internal_error` and the assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admitted_link_peer_that_closes_ends_the_dial() {
    let reply = link_request_to_an_ending_listener(false).await;
    assert_error(reply, lptr_ipc::ERR_DIAL_FAILED, "error-dial-failed");
}

/// An admitted peer that resets before its frame ends the dial.
///
/// The listener admits the dialer and then resets the socket. The dialer
/// meets a reset, not an alert, so the user reads a failed dial.
///
/// Falsification: map the failure of `send_first_frame` and of the first
/// read back to `TrustError::Io` in `wire.rs`. The reply then carries
/// `internal_error` and the assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admitted_link_peer_that_resets_ends_the_dial() {
    let reply = link_request_to_an_ending_listener(true).await;
    assert_error(reply, lptr_ipc::ERR_DIAL_FAILED, "error-dial-failed");
}

/// A target mismatch keeps its own error code and message key.
///
/// The link dial on the local network pins the key of the discovered
/// target. A wrong key ends the handshake with an alert. The shared
/// mapper of every dial path gives that failure its own message.
///
/// Falsification: remove the `PeerBindingMismatch` arm from
/// `dial_secure_error` (lib.rs). The mapper then reports a handshake
/// failure. The code assertion goes RED with
/// `left: "handshake_error" right: "peer_binding_mismatch"`.
#[test]
fn a_target_mismatch_keeps_its_message_key() {
    let reply = lptr_daemon::router::dial_secure_error_to_msg(
        lptr_secure::SecureError::PeerBindingMismatch,
    );
    assert_error(
        reply,
        lptr_ipc::ERR_PEER_BINDING_MISMATCH,
        "error-peer-binding-mismatch",
    );
}

/// The allow flow takes a request of either kind.
///
/// The kind selects the marker that the wire responder writes. It never
/// selects the answer of the command. Neither kind reaches its wire
/// responder here, because no responder registered the request. Both
/// kinds therefore answer the same: the request is not found, the
/// request stays pending, and the store stays empty.
///
/// Falsification: refuse the grant kind in `handle_grant_allow_flow`
/// with the wrong-state error. The second run then reads that code and
/// the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grant_allow_takes_a_request_of_either_kind() {
    for (seed, kind) in [(98u8, LinkKind::Control), (99u8, LinkKind::Grant)] {
        let tmp = tempfile::TempDir::new().expect("the data directory must exist");
        let daemon =
            Arc::new(Daemon::start(tmp.path().to_path_buf()).expect("the daemon must start"));

        // A pending inbound request. The peer key never dials: the
        // state machine alone holds the request.
        let peer_key = lptr_identity::SpkiDer::from(vec![seed; 91]);
        let peer_id = lptr_identity::DeviceId::from_spki(peer_key.as_bytes());
        let outcome = lptr_secure::HandshakeOutcome::from_parts(
            peer_key,
            lptr_secure::SessionMode::LinkOnly,
            Some([0u8; 32]),
        );
        let request_id = {
            let mut mgr = daemon
                .link_manager()
                .lock()
                .expect("the manager lock must hold");
            mgr.create_inbound(&peer_id, outcome, "the offering peer", kind)
                .expect("the manager must take the request")
        };

        let my_uid = unsafe { libc::getuid() };
        let server = lptr_daemon::ipc_server::IpcServer::new(Arc::clone(&daemon), my_uid);
        let sock_path = tmp.path().join("allow.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).expect("the socket must bind");
        let mut client = tokio::net::UnixStream::connect(&sock_path)
            .await
            .expect("the client must connect");
        let (accepted, _) = listener.accept().await.expect("the server must accept");
        server.handle_connection(accepted).await;

        let params = encode_body(&IdParams {
            id: request_id.clone(),
        })
        .expect("the params must encode");
        write_msg(
            &mut client,
            &ClientMsg::Request {
                v: PROTOCOL_VERSION,
                cmd: CMD_GRANT_ALLOW.to_string(),
                params,
            },
        )
        .await
        .expect("the request must go out");

        let reply: ServerMsg = tokio::time::timeout(Duration::from_secs(10), read_msg(&mut client))
            .await
            .expect("the reply must arrive in time")
            .expect("the reply must decode");
        assert_error(reply, ERR_REQUEST_NOT_FOUND, "error-request-not-found");

        // The request stays pending, and the store holds no record.
        {
            let mgr = daemon
                .link_manager()
                .lock()
                .expect("the manager lock must hold");
            let pending = mgr.inbound_requests();
            assert_eq!(
                pending.len(),
                1,
                "the request of {kind} must stay in the list"
            );
            assert_eq!(
                pending[0].id_hex(),
                request_id,
                "the request must keep its identifier"
            );
            assert_eq!(
                pending[0].state,
                RequestState::Pending,
                "the request must stay pending"
            );
        }
        assert!(
            daemon
                .trust_store()
                .lock()
                .expect("the store lock must hold")
                .is_empty(),
            "the answer must write no record"
        );
    }
}
