//! Simulation test for the overlay discover candidate list.
//!
//! A peer without an overlay address is no dial candidate, so the
//! discover reply must skip it.

use lptr_daemon::Daemon;
use lptr_daemon::network::NetworkType;
use lptr_ipc::{CMD_DISCOVER, DiscoverParams, DiscoverResult, ServerMsg, decode_body, encode_body};
use lptr_transport::TransportError;
use lptr_transport::stack::{
    AcceptResult, BoxFut, ConnResult, NetworkStack, OverlayPeer, StackState,
};
use std::net::IpAddr;
use std::sync::Arc;

/// The address of the one real peer in the fixture.
const PEER_ADDR: &str = "198.51.100.2";

/// A fake overlay stack. It reports one peer with an address and one
/// relay peer without an address.
struct MixedPeerStack;

impl NetworkStack for MixedPeerStack {
    fn state_sync(&self) -> StackState {
        StackState::Joined
    }

    fn self_addrs_sync(&self) -> Vec<IpAddr> {
        Vec::new()
    }

    fn peers_sync(&self) -> Vec<OverlayPeer> {
        vec![
            OverlayPeer {
                name: "node".to_string(),
                address: PEER_ADDR.to_string(),
                presence: "online".to_string(),
                path: None,
                relay: None,
                latency_ms: None,
            },
            OverlayPeer {
                name: "relay".to_string(),
                address: String::new(),
                presence: "online".to_string(),
                path: None,
                relay: None,
                latency_ms: None,
            },
        ]
    }

    fn dial(&self, _addr: &str, _port: u16) -> BoxFut<'_, ConnResult> {
        Box::pin(async {
            Err(TransportError::Io {
                context: "fake dial".into(),
                source: std::io::Error::other("not supported"),
            })
        })
    }

    fn listen(&self, _port: u16) -> BoxFut<'_, AcceptResult> {
        Box::pin(async {
            Err(TransportError::Io {
                context: "fake listen".into(),
                source: std::io::Error::other("not supported"),
            })
        })
    }

    fn close(&self) -> BoxFut<'_, ()> {
        Box::pin(async {})
    }
}

/// The overlay discover reply lists only peers with an address, and no
/// candidate carries an identity.
///
/// An overlay peer is a node of the transport network, never a Point.
/// The reply must therefore hold no Device ID. The CLI test reads the
/// rendered rows, which never show the identity fields, so the check
/// belongs here.
///
/// Falsification: drop the address filter in the discover mapping ->
/// the reply carries a second candidate with an empty address and the
/// count assertion fails. Fill `device_id` or `short_id` from the local
/// identity in the overlay discover branch of the router -> the
/// identity assertion fails.
#[tokio::test]
async fn overlay_discover_skips_a_peer_without_an_address() {
    let tmp = tempfile::TempDir::new().unwrap();
    let daemon = Arc::new(Daemon::start(tmp.path().to_path_buf()).unwrap());

    let profile_id = "overlay-mixed".to_string();
    {
        let mut reg = daemon.network_registry().lock().unwrap();
        reg.add(
            profile_id.clone(),
            NetworkType::Easytier,
            "mixed-net".to_string(),
            None,
        )
        .expect("the registry must accept the profile");
    }
    assert!(
        daemon.insert_test_stack(profile_id, Arc::new(MixedPeerStack) as _),
        "insert_test_stack must succeed"
    );

    let params = encode_body(&DiscoverParams {
        network: "mixed-net".to_string(),
    })
    .expect("params must encode");
    let reply = lptr_daemon::router::route(&daemon, CMD_DISCOVER, &params).await;
    let body = match reply {
        ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        } => body,
        other => panic!("discover must succeed: {other:?}"),
    };
    let result: DiscoverResult = decode_body(&body).expect("result must decode");

    assert_eq!(
        result.points.len(),
        1,
        "the reply must hold one candidate: {:?}",
        result.points
    );
    assert_eq!(
        result.points[0].addrs,
        vec![PEER_ADDR.to_string()],
        "the candidate must carry the peer address"
    );
    for point in &result.points {
        assert!(
            point.device_id.is_empty(),
            "an overlay candidate must carry no Device ID: {point:?}"
        );
        assert!(
            point.short_id.is_empty(),
            "an overlay candidate must carry no short Device ID: {point:?}"
        );
    }
}
