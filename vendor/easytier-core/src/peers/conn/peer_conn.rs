use arc_swap::ArcSwapOption;
use crossbeam::atomic::AtomicCell;
use futures::{StreamExt, TryFutureExt};
use std::{
    any::Any,
    fmt::Debug,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};

use tokio::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use guarden::guard;
use hmac::Mac;
use prost::Message;

use tokio::{sync::broadcast, task::JoinSet};

use tracing::Instrument;
use zerocopy::AsBytes;

use snow::{HandshakeState, params::NoiseParams};

use crate::foundation::time::{Duration, timeout};

use super::{
    peer_conn_liveness::{FEATURE as LIVENESS_ECHO_FEATURE, PeerConnLiveness},
    peer_conn_ping::PeerConnPinger,
    peer_session::{PeerSession, PeerSessionAction},
};
use crate::peers::{
    PacketRecvChan, PeerConnectionOrigin, PeerPacketIngress,
    context::{ArcPeerContext, NetworkIdentity, NetworkSecretDigest},
    send_peer_packet_to_chan,
    traffic_metrics::data_packet_payload_len,
};
use crate::{
    config::PeerId,
    packet::{PacketType, ZCPacket},
    peers::conn::peer_session::{PeerSessionStore, SessionKey, UpsertResponderSessionReturn},
    peers::error::Error,
    proto::{
        common::{SecureModeConfig, TunnelInfo},
        core_peer::peer::{PeerConnInfo, PeerConnStats},
        peer_rpc::{
            HandshakeRequest, PeerConnNoiseMsg1Pb, PeerConnNoiseMsg2Pb, PeerConnNoiseMsg3Pb,
            PeerConnSessionActionPb, PeerIdentityType, SecureAuthLevel,
        },
    },
    tunnel::{
        Tunnel, TunnelError, ZCPacketStream,
        filter::{StatsRecorderTunnelFilter, TunnelFilter, TunnelFilterChain, TunnelWithFilter},
        mpsc::{MpscTunnel, MpscTunnelSender},
        stats::{Throughput, WindowLatency},
    },
};

pub type PeerConnId = uuid::Uuid;

const MAGIC: u32 = 0xd1e1a5e1;
const VERSION: u32 = 1;

struct HandshakeRequestDiagnostic<'a>(&'a HandshakeRequest);

impl Debug for HandshakeRequestDiagnostic<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let request = self.0;
        let digest = (!request.network_secret_digest.is_empty()).then_some("<redacted>");
        formatter
            .debug_struct("HandshakeRequest")
            .field("magic", &request.magic)
            .field("my_peer_id", &request.my_peer_id)
            .field("version", &request.version)
            .field("features", &request.features)
            .field("network_name", &request.network_name)
            .field("network_secret_digest", &digest)
            .finish()
    }
}

/// The proof of client secret.
#[derive(Debug)]
struct SecretProof {
    challenge: Vec<u8>,
    proof: Vec<u8>,
}

/// The result of noise handshake.
#[derive(Debug)]
#[allow(dead_code)]
struct NoiseHandshakeResult {
    peer_id: PeerId,
    session: Arc<PeerSession>,
    local_static_pubkey: Vec<u8>,
    remote_static_pubkey: Vec<u8>,
    secure_auth_level: SecureAuthLevel,
    peer_identity_type: PeerIdentityType,
    remote_network_name: String,

    secret_digest: Vec<u8>,

    // foreign network manager use this to verify peer.
    // the challenge will be sent to authorized peer and compare the proof against it.
    client_secret_proof: Option<SecretProof>,
    remote_features: Vec<String>,
}

#[derive(Clone)]
struct PeerSessionTunnelFilter {
    enabled: bool,
    my_peer_id: Arc<AtomicCell<PeerId>>,
    peer_id: Arc<AtomicCell<Option<PeerId>>>,
    session: Arc<ArcSwapOption<PeerSession>>,
}

impl PeerSessionTunnelFilter {
    fn new_with_peer(my_peer_id: PeerId, enabled: bool) -> Self {
        Self {
            enabled,
            my_peer_id: Arc::new(AtomicCell::new(my_peer_id)),
            peer_id: Arc::new(AtomicCell::new(None)),
            session: Arc::new(ArcSwapOption::empty()),
        }
    }

    fn set_my_peer_id(&self, my_peer_id: PeerId) {
        self.my_peer_id.store(my_peer_id);
    }

    fn set_peer_id(&self, peer_id: PeerId) {
        self.peer_id.store(Some(peer_id));
    }

    fn set_session(&self, session: Arc<PeerSession>) {
        self.session.store(Some(session));
    }

    fn should_skip_encrypt(&self, hdr: &crate::packet::PeerManagerHeader) -> bool {
        hdr.packet_type == PacketType::NoiseHandshakeMsg1 as u8
            || hdr.packet_type == PacketType::NoiseHandshakeMsg2 as u8
            || hdr.packet_type == PacketType::NoiseHandshakeMsg3 as u8
            || hdr.packet_type == PacketType::RelayHandshake as u8
            || hdr.packet_type == PacketType::RelayHandshakeAck as u8
            || hdr.packet_type == PacketType::Ping as u8
            || hdr.packet_type == PacketType::Pong as u8
    }
}

impl TunnelFilter for PeerSessionTunnelFilter {
    type FilterOutput = ();

    fn before_send(&self, mut data: crate::tunnel::SinkItem) -> Option<crate::tunnel::SinkItem> {
        if !self.enabled {
            return Some(data);
        }

        let Some(hdr) = data.peer_manager_header() else {
            return Some(data);
        };

        if self.should_skip_encrypt(hdr) {
            return Some(data);
        }

        let Some(peer_id) = self.peer_id.load() else {
            return Some(data);
        };

        let my_peer_id = self.my_peer_id.load();
        if my_peer_id != hdr.from_peer_id.get() || hdr.to_peer_id.get() != peer_id {
            return Some(data);
        }

        let session_guard = self.session.load();
        let Some(session) = session_guard.as_deref() else {
            return Some(data);
        };
        if let Err(e) = session.encrypt_payload(my_peer_id, peer_id, &mut data) {
            tracing::warn!(
                ?my_peer_id,
                ?peer_id,
                ?e,
                "PeerSessionTunnelFilter: encrypt failed, dropping packet"
            );
            return None;
        }

        Some(data)
    }

    fn after_received(&self, data: crate::tunnel::StreamItem) -> Option<crate::tunnel::StreamItem> {
        if !self.enabled {
            return Some(data);
        }

        let mut data = match data {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };

        let Some(hdr) = data.peer_manager_header() else {
            return Some(Ok(data));
        };

        if self.should_skip_encrypt(hdr) {
            return Some(Ok(data));
        }

        let from_peer_id = hdr.from_peer_id.get();
        if from_peer_id == 0 {
            return Some(Ok(data));
        }

        let Some(peer_id) = self.peer_id.load() else {
            return Some(Ok(data));
        };

        if from_peer_id != peer_id {
            return Some(Ok(data));
        }

        let session_guard = self.session.load();
        let Some(session) = session_guard.as_deref() else {
            return Some(Ok(data));
        };

        let my_peer_id = self.my_peer_id.load();
        if hdr.to_peer_id.get() != my_peer_id {
            return Some(Ok(data));
        }

        if let Err(e) = session.decrypt_payload(from_peer_id, my_peer_id, &mut data) {
            if !session.is_valid() {
                // Session auto-invalidated after too many consecutive failures.
                // Close the connection to trigger reconnection with a fresh handshake.
                tracing::error!(?e, "session invalidated, closing connection");
                return Some(Err(TunnelError::InternalError(
                    "session invalidated due to consecutive decrypt failures".to_string(),
                )));
            }
            // Transient failure, drop this packet but keep the connection alive.
            return None;
        }

        Some(Ok(data))
    }

    fn filter_output(&self) {}
}

pub struct PeerConnCloseNotify {
    conn_id: PeerConnId,
    sender: Arc<std::sync::Mutex<Option<broadcast::Sender<()>>>>,
}

impl PeerConnCloseNotify {
    fn new(conn_id: PeerConnId) -> Self {
        let (sender, _) = broadcast::channel(1);
        Self {
            conn_id,
            sender: Arc::new(std::sync::Mutex::new(Some(sender))),
        }
    }

    fn notify_close(&self) {
        self.sender.lock().unwrap().take();
    }

    pub async fn get_waiter(&self) -> Option<broadcast::Receiver<()>> {
        if let Some(sender) = self.sender.lock().unwrap().as_mut() {
            let receiver = sender.subscribe();
            return Some(receiver);
        }
        None
    }

    pub fn get_conn_id(&self) -> PeerConnId {
        self.conn_id
    }

    pub fn is_closed(&self) -> bool {
        self.sender.lock().unwrap().is_none()
    }
}

pub struct PeerConn {
    conn_id: PeerConnId,
    origin: PeerConnectionOrigin,

    my_peer_id: PeerId,
    peer_id_hint: Option<PeerId>,
    context: ArcPeerContext,

    secure_mode_cfg: Option<SecureModeConfig>,
    session_filter: PeerSessionTunnelFilter,
    noise_handshake_result: Option<NoiseHandshakeResult>,

    #[allow(dead_code)]
    tunnel: Arc<Mutex<Box<dyn Any + Send + 'static>>>,
    sink: MpscTunnelSender,
    recv: Mutex<Option<Pin<Box<dyn ZCPacketStream>>>>,
    tunnel_info: Option<TunnelInfo>,

    tasks: JoinSet<Result<(), TunnelError>>,

    info: Option<HandshakeRequest>,
    is_client: Option<bool>,

    // remote or local
    is_hole_punched: bool,

    close_event_notifier: Arc<PeerConnCloseNotify>,

    ctrl_resp_sender: broadcast::Sender<ZCPacket>,

    latency_stats: Arc<WindowLatency>,
    throughput: Arc<Throughput>,
    loss_rate_stats: Arc<AtomicU32>,
    liveness: PeerConnLiveness,

    peer_session_store: Arc<PeerSessionStore>,
    my_encrypt_algo: String,
}

impl Debug for PeerConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerConn")
            .field("conn_id", &self.conn_id)
            .field("my_peer_id", &self.my_peer_id)
            .field("info", &self.info.as_ref().map(HandshakeRequestDiagnostic))
            .finish()
    }
}

impl PeerConn {
    #[cfg(test)]
    pub(crate) fn new(
        my_peer_id: PeerId,
        context: ArcPeerContext,
        tunnel: Box<dyn Tunnel>,
        peer_session_store: Arc<PeerSessionStore>,
    ) -> Self {
        Self::new_with_peer_id_hint_and_origin(
            my_peer_id,
            context,
            tunnel,
            None,
            peer_session_store,
            PeerConnectionOrigin::Network,
        )
    }

    pub(crate) fn new_with_peer_id_hint_and_origin(
        my_peer_id: PeerId,
        context: ArcPeerContext,
        tunnel: Box<dyn Tunnel>,
        peer_id_hint: Option<PeerId>,
        peer_session_store: Arc<PeerSessionStore>,
        origin: PeerConnectionOrigin,
    ) -> Self {
        let flags = context.flags();
        let tunnel_info = tunnel.info();
        let (ctrl_sender, _ctrl_receiver) = broadcast::channel(8);

        let secure_mode_cfg = context.secure_mode();
        let session_filter = PeerSessionTunnelFilter::new_with_peer(
            my_peer_id,
            secure_mode_cfg
                .as_ref()
                .map(|cfg| cfg.enabled)
                .unwrap_or(false),
        );

        let peer_conn_tunnel_filter = StatsRecorderTunnelFilter::new();
        let throughput = peer_conn_tunnel_filter.filter_output();
        let liveness = PeerConnLiveness::new();
        let filter_chain = TunnelFilterChain::new(session_filter.clone(), peer_conn_tunnel_filter)
            .chain(liveness.clone());
        let peer_conn_tunnel = TunnelWithFilter::new(tunnel, filter_chain);
        let mut mpsc_tunnel = MpscTunnel::new(peer_conn_tunnel, Some(Duration::from_secs(7)));

        let (recv, sink) = (mpsc_tunnel.get_stream(), mpsc_tunnel.get_sink());

        let conn_id = PeerConnId::new_v4();
        let my_encrypt_algo = flags.encryption_algorithm;

        PeerConn {
            conn_id,
            origin,

            my_peer_id,
            peer_id_hint,
            context,

            secure_mode_cfg,
            session_filter,
            noise_handshake_result: None,

            tunnel: Arc::new(Mutex::new(
                Box::new(guard!([mut mpsc_tunnel] mpsc_tunnel.close()))
                    as Box<dyn Any + Send + 'static>,
            )),
            sink,
            recv: Mutex::new(Some(recv)),
            tunnel_info,

            tasks: JoinSet::new(),

            info: None,
            is_client: None,

            is_hole_punched: true,

            close_event_notifier: Arc::new(PeerConnCloseNotify::new(conn_id)),

            ctrl_resp_sender: ctrl_sender,

            latency_stats: Arc::new(WindowLatency::new(15)),
            throughput,
            loss_rate_stats: Arc::new(AtomicU32::new(0)),
            liveness,

            peer_session_store,
            my_encrypt_algo,
        }
    }

    fn get_peer_session_store(&self) -> &Arc<PeerSessionStore> {
        &self.peer_session_store
    }

    pub fn is_secure_mode_enabled(&self) -> bool {
        self.secure_mode_cfg
            .as_ref()
            .map(|cfg| cfg.enabled)
            .unwrap_or(false)
    }

    // pri, pub
    fn get_keypair(&self) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let cfg = self
            .secure_mode_cfg
            .as_ref()
            .ok_or_else(|| Error::WaitRespError("secure mode config not set".to_owned()))?;
        Ok((
            cfg.private_key()?.as_bytes().to_vec(),
            cfg.public_key()?.as_bytes().to_vec(),
        ))
    }

    pub fn get_conn_id(&self) -> PeerConnId {
        self.conn_id
    }

    pub(crate) fn is_attached(&self) -> bool {
        self.origin == PeerConnectionOrigin::Attached
    }

    pub fn set_is_hole_punched(&mut self, is_hole_punched: bool) {
        self.is_hole_punched = is_hole_punched;
    }

    pub fn is_hole_punched(&self) -> bool {
        self.is_hole_punched
    }

    pub fn is_closed(&self) -> bool {
        self.close_event_notifier.is_closed()
    }

    async fn wait_handshake(&self, need_retry: &mut bool) -> Result<HandshakeRequest, Error> {
        *need_retry = false;

        let mut locked = self.recv.lock().await;
        let recv = locked.as_mut().unwrap();
        let rsp = match recv.next().await {
            Some(Ok(rsp)) => rsp,
            Some(Err(e)) => {
                return Err(Error::WaitRespError(format!(
                    "conn recv error during wait handshake response, err: {:?}",
                    e
                )));
            }
            None => {
                return Err(Error::WaitRespError(
                    "conn closed during wait handshake response".to_owned(),
                ));
            }
        };

        *need_retry = true;
        let rsp_len = rsp.buf_len() as u64;

        let Some(peer_mgr_hdr) = rsp.peer_manager_header() else {
            return Err(Error::WaitRespError(format!(
                "unexpected packet: cannot decode peer manager hdr, packet size: {}",
                rsp.buf_len()
            )));
        };

        if peer_mgr_hdr.packet_type != PacketType::HandShake as u8 {
            return Err(Error::WaitRespError(format!(
                "unexpected packet type: {:?}, packet size: {}",
                peer_mgr_hdr.packet_type,
                rsp.buf_len()
            )));
        }

        let rsp = HandshakeRequest::decode(rsp.payload()).map_err(|e| {
            Error::WaitRespError(format!("decode handshake response error: {:?}", e))
        })?;

        if rsp.network_secret_digest.len() != std::mem::size_of::<NetworkSecretDigest>() {
            return Err(Error::WaitRespError(
                "invalid network secret digest".to_owned(),
            ));
        }

        self.record_control_rx(&rsp.network_name, rsp_len);

        Ok(rsp)
    }

    async fn wait_handshake_loop(&self) -> Result<HandshakeRequest, Error> {
        timeout(Duration::from_secs(5), async move {
            loop {
                let mut need_retry = true;
                match self.wait_handshake(&mut need_retry).await {
                    Ok(rsp) => return Ok(rsp),
                    Err(e) => {
                        tracing::warn!("wait handshake error: {:?}", e);
                        if !need_retry {
                            return Err(e);
                        }
                    }
                }
            }
        })
        .map_err(|e| Error::WaitRespError(format!("wait handshake timeout: {:?}", e)))
        .await?
    }

    async fn send_handshake(
        &self,
        send_secret_digest: bool,
        metric_network_name: &str,
    ) -> Result<(), Error> {
        let network = self.context.network_identity();
        let mut req = HandshakeRequest {
            magic: MAGIC,
            my_peer_id: self.my_peer_id,
            version: VERSION,
            features: vec![LIVENESS_ECHO_FEATURE.to_owned()],
            network_name: network.network_name.clone(),
            ..Default::default()
        };

        // only send network secret digest if the network is the same
        if send_secret_digest {
            req.network_secret_digest
                .extend_from_slice(&network.secret_digest().unwrap_or_default());
        } else {
            // fill zero
            req.network_secret_digest
                .extend_from_slice(&[0u8; std::mem::size_of::<NetworkSecretDigest>()]);
        }

        let hs_req = req.encode_to_vec();
        let mut zc_packet = ZCPacket::new_with_payload(hs_req.as_bytes());
        zc_packet.fill_peer_manager_hdr(
            self.my_peer_id,
            PeerId::default(),
            PacketType::HandShake as u8,
        );
        let pkt_len = zc_packet.buf_len() as u64;

        self.sink.send(zc_packet).await.map_err(|e| {
            tracing::warn!("send handshake request error: {:?}", e);
            Error::WaitRespError("send handshake request error".to_owned())
        })?;
        self.record_control_tx(metric_network_name, pkt_len);

        // yield to send the response packet
        tokio::task::yield_now().await;

        Ok(())
    }

    fn decode_handshake_packet(pkt: &ZCPacket) -> Result<HandshakeRequest, Error> {
        let Some(peer_mgr_hdr) = pkt.peer_manager_header() else {
            return Err(Error::WaitRespError(
                "unexpected packet: cannot decode peer manager hdr".to_owned(),
            ));
        };

        if peer_mgr_hdr.packet_type != PacketType::HandShake as u8 {
            return Err(Error::WaitRespError(format!(
                "unexpected packet type: {:?}",
                peer_mgr_hdr.packet_type
            )));
        }

        let rsp = HandshakeRequest::decode(pkt.payload()).map_err(|e| {
            Error::WaitRespError(format!("decode handshake response error: {:?}", e))
        })?;

        if rsp.network_secret_digest.len() != std::mem::size_of::<NetworkSecretDigest>() {
            return Err(Error::WaitRespError(
                "invalid network secret digest".to_owned(),
            ));
        }

        Ok(rsp)
    }

    async fn recv_next_peer_manager_packet(
        &self,
        expected_pkt_type: Option<PacketType>,
    ) -> Result<ZCPacket, Error> {
        let mut locked = self.recv.lock().await;
        let recv = locked.as_mut().unwrap();

        loop {
            let Some(ret) = recv.next().await else {
                return Err(Error::WaitRespError(
                    "conn closed during wait handshake response".to_owned(),
                ));
            };
            let pkt = match ret {
                Ok(v) => v,
                Err(e) => {
                    return Err(Error::WaitRespError(format!(
                        "conn recv error during wait handshake response, err: {:?}",
                        e
                    )));
                }
            };

            let Some(peer_mgr_hdr) = pkt.peer_manager_header() else {
                continue;
            };

            if expected_pkt_type.is_none()
                || peer_mgr_hdr.packet_type == *expected_pkt_type.as_ref().unwrap() as u8
            {
                return Ok(pkt);
            }
        }
    }

    fn decode_b64_32(input: &str) -> Result<Vec<u8>, Error> {
        let decoded = BASE64_STANDARD
            .decode(input)
            .map_err(|e| Error::WaitRespError(format!("base64 decode failed: {e:?}")))?;
        if decoded.len() != 32 {
            return Err(Error::WaitRespError(format!(
                "invalid key length: {}",
                decoded.len()
            )));
        }
        Ok(decoded)
    }

    fn get_pinned_remote_static_pubkey_b64(&self) -> Option<String> {
        self.context
            .pinned_remote_static_pubkey(self.tunnel_info.as_ref())
    }

    async fn send_noise_msg<Msg: prost::Message + Debug>(
        &self,
        pb: Msg,
        packet_type: PacketType,
        remote_peer_id: PeerId,
        metric_network_name: &str,
        hs: &mut snow::HandshakeState,
    ) -> Result<(), Error> {
        tracing::info!(
            "send noise msg: packet_type: {:?}, from: {:?}, to: {:?}",
            packet_type,
            self.my_peer_id,
            remote_peer_id
        );
        let payload = pb.encode_to_vec();
        let mut msg = vec![0u8; 4096];
        let msg_len = hs
            .write_message(&payload, &mut msg)
            .map_err(|e| Error::WaitRespError(format!("noise write msg1 failed: {e:?}")))?;
        let mut pkt = ZCPacket::new_with_payload(&msg[..msg_len]);
        pkt.fill_peer_manager_hdr(self.my_peer_id, remote_peer_id, packet_type as u8);
        let pkt_len = pkt.buf_len() as u64;
        self.sink.send(pkt).await?;
        self.record_control_tx(metric_network_name, pkt_len);
        Ok(())
    }

    /// Unified remote peer authentication verification.
    ///
    /// Auth outcome matrix (current behavior):
    ///
    /// | Client role | Server role | Typical credential condition | Client auth level | Server auth level | Client sees server type | Server sees client type |
    /// | --- | --- | --- | --- | --- | --- | --- |
    /// | Admin | Admin | same network_secret, proof verified | NetworkSecretConfirmed | NetworkSecretConfirmed | Admin | Admin |
    /// | Credential | Admin | client pubkey is trusted by admin | EncryptedUnauthenticated | PeerVerified | Admin | Credential |
    /// | Credential | Admin | client pubkey is unknown | handshake may fail | handshake reject | unknown | unknown |
    /// | Admin | SharedNode | pinned key match | PeerVerified | EncryptedUnauthenticated | SharedNode | Admin |
    /// | Admin | SharedNode | local has no pinned key requirement | EncryptedUnauthenticated | EncryptedUnauthenticated | SharedNode | Admin |
    /// | Credential | SharedNode | no pin and not trusted | EncryptedUnauthenticated | EncryptedUnauthenticated | SharedNode | Credential |
    /// | Credential | Credential | should reject | handshake reject | handshake reject | unknown | unknown |
    ///
    /// Logic (in priority order):
    /// 1. **NetworkSecretConfirmed**: proof verification succeeds
    /// 2. **PeerVerified**: pinned_pubkey matches and is in trusted list
    ///    (if no network_secret, pinned_pubkey must be in trusted list)
    /// 3. **PeerVerified**: pubkey is in trusted list
    /// 4. **EncryptedUnauthenticated**: initiator without network_secret
    /// 5. **Reject**: none of the above
    #[allow(clippy::too_many_arguments)]
    fn verify_remote_auth(
        &self,
        proof: Option<&[u8]>,
        handshake_hash: &[u8],
        remote_pubkey: &[u8],
        pinned_pubkey: Option<&[u8]>,
        has_network_secret: bool,
        is_initiator: bool,
        remote_network_name: &str,
    ) -> Result<SecureAuthLevel, Error> {
        // 1. Verify proof
        if let Some(proof) = proof
            && let Some(mac) = self.context.secret_proof(handshake_hash)
            && mac.verify_slice(proof).is_ok()
        {
            return Ok(SecureAuthLevel::NetworkSecretConfirmed);
        }

        // 2. Check pinned pubkey
        if let Some(pinned) = pinned_pubkey {
            if pinned != remote_pubkey {
                return Err(Error::WaitRespError(
                    "pinned remote static pubkey mismatch".to_owned(),
                ));
            }
            // If no network_secret, pinned key must be in trusted list
            if !has_network_secret
                && !self
                    .context
                    .is_pubkey_trusted(remote_pubkey, remote_network_name)
            {
                return Err(Error::WaitRespError(
                    "pinned pubkey not in trusted list".to_owned(),
                ));
            }
            return Ok(SecureAuthLevel::PeerVerified);
        }

        // 3. Check if pubkey is in trusted list
        if self
            .context
            .is_pubkey_trusted(remote_pubkey, remote_network_name)
        {
            return Ok(SecureAuthLevel::PeerVerified);
        }

        // 4. If we are the initiator without network_secret, keep encrypted channel only.
        if is_initiator && !has_network_secret {
            return Ok(SecureAuthLevel::EncryptedUnauthenticated);
        }

        // 5. Reject
        Err(Error::WaitRespError(
            "authentication failed: invalid proof and unknown credential".to_owned(),
        ))
    }

    fn classify_remote_identity(
        &self,
        remote_network_name: &str,
        secure_auth_level: SecureAuthLevel,
        remote_role_hint_is_same_network: bool,
        remote_sent_secret_proof: bool,
        is_client: bool,
    ) -> PeerIdentityType {
        if !remote_role_hint_is_same_network || remote_network_name != self.context.network_name() {
            if is_client {
                PeerIdentityType::SharedNode
            } else if remote_sent_secret_proof {
                PeerIdentityType::Admin
            } else {
                PeerIdentityType::Credential
            }
        } else {
            if matches!(secure_auth_level, SecureAuthLevel::NetworkSecretConfirmed)
                || remote_sent_secret_proof
            {
                return PeerIdentityType::Admin;
            }

            PeerIdentityType::Credential
        }
    }

    async fn do_noise_handshake_as_client(&self) -> Result<NoiseHandshakeResult, Error> {
        let prologue = b"easytier-peerconn-noise".to_vec();

        let params: NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256"
            .parse()
            .map_err(|e| Error::WaitRespError(format!("parse noise params failed: {e:?}")))?;

        let pinned_remote_pubkey = self
            .get_pinned_remote_static_pubkey_b64()
            .map(|v| Self::decode_b64_32(&v))
            .transpose()?;

        let builder = snow::Builder::new(params);
        let (local_private_key, local_static_pubkey) = self.get_keypair()?;

        let network = self.context.network_identity();
        let a_session_generation = self
            .peer_id_hint
            .and_then(|peer_id| {
                self.get_peer_session_store()
                    .get(&SessionKey::new(network.network_name.clone(), peer_id))
            })
            .map(|s| s.session_generation());

        let a_conn_id = uuid::Uuid::new_v4();
        let msg1_pb = PeerConnNoiseMsg1Pb {
            version: VERSION,
            a_network_name: network.network_name.clone(),
            a_session_generation,
            a_conn_id: Some(a_conn_id.into()),
            client_encryption_algorithm: self.my_encrypt_algo.clone(),
            features: vec![LIVENESS_ECHO_FEATURE.to_owned()],
        };

        let mut hs = builder
            .prologue(&prologue)?
            .local_private_key(&local_private_key)?
            .build_initiator()?;

        self.send_noise_msg(
            msg1_pb,
            PacketType::NoiseHandshakeMsg1,
            PeerId::default(),
            &network.network_name,
            &mut hs,
        )
        .await?;

        let server_handshake_hash = hs.get_handshake_hash().to_vec();

        let msg2 = timeout(
            Duration::from_secs(5),
            self.recv_next_peer_manager_packet(Some(PacketType::NoiseHandshakeMsg2)),
        )
        .await??;
        self.record_control_rx(&network.network_name, msg2.buf_len() as u64);
        let remote_peer_id = msg2.get_src_peer_id().expect("missing src peer id");
        if let Some(hint) = self.peer_id_hint
            && hint != remote_peer_id
        {
            return Err(Error::WaitRespError("peer_id mismatch".to_owned()));
        }
        let msg2_pb = Self::decode_handshake_message::<PeerConnNoiseMsg2Pb>(
            PacketType::NoiseHandshakeMsg2,
            Some(&mut hs),
            msg2,
        )?;
        if msg2_pb.a_conn_id_echo != Some(a_conn_id.into()) {
            return Err(Error::WaitRespError(
                "noise msg2 conn_id_echo mismatch".to_owned(),
            ));
        }
        let action = PeerConnSessionActionPb::try_from(msg2_pb.action)
            .map_err(|_| Error::WaitRespError("invalid session action".to_owned()))?;
        let remote_network_name = msg2_pb.b_network_name.clone();
        let remote_sent_secret_proof = msg2_pb.secret_proof_32.is_some();

        if remote_network_name == network.network_name && msg2_pb.role_hint != 1 {
            return Err(Error::WaitRespError(
                "role_hint must be 1 when network_name is same".to_owned(),
            ));
        }

        let handshake_hash_for_proof = hs.get_handshake_hash().to_vec();
        let secret_proof_32 = self
            .context
            .secret_proof(&handshake_hash_for_proof)
            .map(|mac| mac.finalize().into_bytes().to_vec());

        let secret_digest = self.context.secret_digest(&network);

        let msg3_pb = PeerConnNoiseMsg3Pb {
            a_conn_id_echo: Some(a_conn_id.into()),
            b_conn_id_echo: msg2_pb.b_conn_id,
            secret_proof_32,
            secret_digest: secret_digest.clone(),
        };
        self.send_noise_msg(
            msg3_pb,
            PacketType::NoiseHandshakeMsg3,
            remote_peer_id,
            &network.network_name,
            &mut hs,
        )
        .await?;

        let remote_static = hs
            .get_remote_static()
            .map(|x: &[u8]| x.to_vec())
            .unwrap_or_default();
        let remote_static_key = if remote_static.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&remote_static);
            Some(key)
        } else {
            None
        };

        // Verify server authentication using unified logic
        let secure_auth_level = if msg2_pb.role_hint != 1 && pinned_remote_pubkey.is_none() {
            SecureAuthLevel::EncryptedUnauthenticated
        } else {
            self.verify_remote_auth(
                msg2_pb.secret_proof_32.as_deref(),
                &server_handshake_hash,
                &remote_static,
                pinned_remote_pubkey.as_deref(),
                network.network_secret.is_some(),
                true, // is_initiator
                &remote_network_name,
            )?
        };
        let peer_identity_type = self.classify_remote_identity(
            &remote_network_name,
            secure_auth_level,
            msg2_pb.role_hint == 1,
            remote_sent_secret_proof,
            true,
        );

        let algo = self.context.flags().encryption_algorithm.clone();
        let root_key = msg2_pb
            .root_key_32
            .as_deref()
            .filter(|v| v.len() == 32)
            .map(|v| {
                let mut key = [0u8; 32];
                key.copy_from_slice(v);
                key
            });
        let session_action = match action {
            PeerConnSessionActionPb::Join => PeerSessionAction::Join,
            PeerConnSessionActionPb::Sync => PeerSessionAction::Sync,
            PeerConnSessionActionPb::Create => PeerSessionAction::Create,
        };
        let session = self.get_peer_session_store().apply_initiator_action(
            &SessionKey::new(network.network_name.clone(), remote_peer_id),
            session_action,
            msg2_pb.b_session_generation,
            root_key,
            msg2_pb.initial_epoch,
            algo,
            msg2_pb.server_encryption_algorithm.clone(),
            remote_static_key,
        )?;

        Ok(NoiseHandshakeResult {
            peer_id: remote_peer_id,
            session,
            local_static_pubkey: local_static_pubkey.to_vec(),
            remote_static_pubkey: remote_static,
            secure_auth_level,
            peer_identity_type,
            remote_network_name,
            // we have authorized the peer with noise handshake, so just set secret digest same as us even remote is a shared node.
            secret_digest,
            client_secret_proof: None,
            remote_features: msg2_pb.features,
        })
    }

    fn decode_handshake_message<MsgT>(
        expected_pkt_type: PacketType,
        hs: Option<&mut HandshakeState>,
        pkt: ZCPacket,
    ) -> Result<MsgT, Error>
    where
        MsgT: prost::Message + Default,
    {
        tracing::info!(
            "decode_handshake_message: {:?}, expected_pkt_type: {:?}",
            pkt,
            expected_pkt_type
        );
        let Some(hdr) = pkt.peer_manager_header() else {
            return Err(Error::WaitRespError(
                "packet without peer manager header".to_owned(),
            ));
        };

        if hdr.packet_type != expected_pkt_type as u8 {
            return Err(Error::WaitRespError(format!(
                "packet type not {:?}",
                expected_pkt_type
            )));
        }

        let msg = match hs {
            Some(hs) => {
                let mut out = vec![0u8; 4096];
                let out_len = hs
                    .read_message(pkt.payload(), &mut out)
                    .map_err(|e| Error::WaitRespError(format!("noise read msg failed: {e:?}")))?;
                MsgT::decode(&out[..out_len])
                    .map_err(|e| Error::WaitRespError(format!("decode message failed: {e:?}")))?
            }
            None => MsgT::decode(pkt.payload())
                .map_err(|e| Error::WaitRespError(format!("decode message failed: {e:?}")))?,
        };

        Ok(msg)
    }

    async fn do_noise_handshake_as_server<Fn>(
        &mut self,
        first_msg1: ZCPacket,
        mut handshake_recved: Fn,
    ) -> Result<NoiseHandshakeResult, Error>
    where
        Fn: FnMut(&mut PeerConn, &str) -> Result<(), Error> + Send,
    {
        let prologue = b"easytier-peerconn-noise".to_vec();

        let params: NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256"
            .parse()
            .map_err(|e| Error::WaitRespError(format!("parse noise params failed: {e:?}")))?;
        let builder = snow::Builder::new(params);

        let (local_static_private_key, local_static_pubkey) = self.get_keypair()?;

        let mut hs = builder
            .prologue(&prologue)?
            .local_private_key(&local_static_private_key)?
            .build_responder()?;

        let remote_peer_id = first_msg1
            .get_src_peer_id()
            .expect("msg1 must have src peer id");
        let first_msg1_len = first_msg1.buf_len() as u64;

        let msg1_pb = Self::decode_handshake_message::<PeerConnNoiseMsg1Pb>(
            PacketType::NoiseHandshakeMsg1,
            Some(&mut hs),
            first_msg1,
        )?;
        let remote_network_name = msg1_pb.a_network_name.clone();
        self.record_control_rx(&remote_network_name, first_msg1_len);

        // this may update my peer id
        handshake_recved(self, &remote_network_name)?;

        let server_network_name = self.context.network_name();
        let (role_hint, secret_proof_32) = if msg1_pb.a_network_name == server_network_name {
            (
                1,
                self.context
                    .secret_proof(hs.get_handshake_hash())
                    .map(|m| m.finalize().into_bytes().to_vec()),
            )
        } else {
            (2, None)
        };

        let algo = self.context.flags().encryption_algorithm.clone();
        let UpsertResponderSessionReturn {
            session,
            action,
            session_generation: b_session_generation,
            root_key: root_key_32,
            initial_epoch,
        } = self.get_peer_session_store().upsert_responder_session(
            &SessionKey::new(remote_network_name.clone(), remote_peer_id),
            msg1_pb.a_session_generation,
            algo.clone(),
            msg1_pb.client_encryption_algorithm.clone(),
            None,
        )?;

        let b_conn_id = uuid::Uuid::new_v4();
        let msg2_pb = PeerConnNoiseMsg2Pb {
            b_network_name: server_network_name,
            role_hint,
            action: match action {
                PeerSessionAction::Join => PeerConnSessionActionPb::Join as i32,
                PeerSessionAction::Sync => PeerConnSessionActionPb::Sync as i32,
                PeerSessionAction::Create => PeerConnSessionActionPb::Create as i32,
            },
            b_session_generation,
            root_key_32: root_key_32.map(|k| k.to_vec()),
            initial_epoch,
            b_conn_id: Some(b_conn_id.into()),
            a_conn_id_echo: msg1_pb.a_conn_id,
            secret_proof_32,
            server_encryption_algorithm: algo,
            features: vec![LIVENESS_ECHO_FEATURE.to_owned()],
        };
        self.send_noise_msg(
            msg2_pb,
            PacketType::NoiseHandshakeMsg2,
            remote_peer_id,
            &remote_network_name,
            &mut hs,
        )
        .await?;

        let handshake_hash_for_proof = hs.get_handshake_hash().to_vec();

        let msg3_pkt = timeout(
            Duration::from_secs(5),
            self.recv_next_peer_manager_packet(Some(PacketType::NoiseHandshakeMsg3)),
        )
        .await??;
        self.record_control_rx(&remote_network_name, msg3_pkt.buf_len() as u64);
        let msg3_pb = Self::decode_handshake_message::<PeerConnNoiseMsg3Pb>(
            PacketType::NoiseHandshakeMsg3,
            Some(&mut hs),
            msg3_pkt,
        )?;

        if msg3_pb.a_conn_id_echo != msg1_pb.a_conn_id {
            return Err(Error::WaitRespError(
                "noise msg3 a_conn_id mismatch".to_owned(),
            ));
        }
        if msg3_pb.b_conn_id_echo != Some(b_conn_id.into()) {
            return Err(Error::WaitRespError(
                "noise msg3 b_conn_id mismatch".to_owned(),
            ));
        }

        let remote_static = hs
            .get_remote_static()
            .map(|x: &[u8]| x.to_vec())
            .unwrap_or_default();
        let remote_static_key = if remote_static.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&remote_static);
            Some(key)
        } else {
            None
        };
        session.check_or_set_peer_static_pubkey(remote_static_key)?;

        // Verify client authentication using unified logic
        // Note: Server doesn't use pinned_pubkey since it's the responder
        let secure_auth_level = if role_hint == 1 {
            self.verify_remote_auth(
                msg3_pb.secret_proof_32.as_deref(),
                &handshake_hash_for_proof,
                &remote_static,
                None, // Server doesn't have pinned_remote_pubkey
                self.context.network_identity().network_secret.is_some(),
                false, // is_initiator
                &remote_network_name,
            )?
        } else {
            SecureAuthLevel::EncryptedUnauthenticated
        };
        let peer_identity_type = self.classify_remote_identity(
            &remote_network_name,
            secure_auth_level,
            role_hint == 1,
            msg3_pb.secret_proof_32.is_some(),
            false,
        );

        Ok(NoiseHandshakeResult {
            peer_id: remote_peer_id,
            session,
            local_static_pubkey: local_static_pubkey.to_vec(),
            remote_static_pubkey: remote_static,
            secure_auth_level,
            peer_identity_type,
            remote_network_name,
            secret_digest: msg3_pb.secret_digest,
            client_secret_proof: msg3_pb.secret_proof_32.as_ref().map(|p| SecretProof {
                challenge: handshake_hash_for_proof,
                proof: p.clone(),
            }),
            remote_features: msg1_pb.features,
        })
    }

    fn build_handshake_rsp(&self, noise: &NoiseHandshakeResult) -> HandshakeRequest {
        tracing::info!(
            "build_handshake_rsp: peer_id: {:?}, secure_auth_level: {:?}, peer_identity_type: {:?}, remote_network_name: {:?}, remote_features: {:?}",
            noise.peer_id,
            noise.secure_auth_level,
            noise.peer_identity_type,
            noise.remote_network_name,
            noise.remote_features
        );
        HandshakeRequest {
            magic: MAGIC,
            my_peer_id: noise.peer_id,
            version: VERSION,
            network_name: noise.remote_network_name.clone(),

            features: noise.remote_features.clone(),
            network_secret_digest: noise.secret_digest.clone(),
        }
    }

    #[tracing::instrument(skip(handshake_recved))]
    pub async fn do_handshake_as_server_ext<Fn>(
        &mut self,
        mut handshake_recved: Fn,
    ) -> Result<(), Error>
    where
        Fn: FnMut(&mut PeerConn, &str) -> Result<(), Error> + Send,
    {
        let first_pkt = timeout(
            Duration::from_secs(5),
            self.recv_next_peer_manager_packet(None),
        )
        .await??;
        let Some(hdr) = first_pkt.peer_manager_header() else {
            return Err(Error::WaitRespError(
                "first packet must have peer manager header".to_owned(),
            ));
        };

        if self.is_secure_mode_enabled() && hdr.packet_type == PacketType::NoiseHandshakeMsg1 as u8
        {
            let noise = self
                .do_noise_handshake_as_server(first_pkt, handshake_recved)
                .await?;
            // construct handshake rsp from noise result for compat.
            let handshake_rsp = self.build_handshake_rsp(&noise);
            self.session_filter.set_session(noise.session.clone());
            self.session_filter.set_peer_id(noise.peer_id);
            self.noise_handshake_result = Some(noise);

            self.info = Some(handshake_rsp);
            self.is_client = Some(false);
        } else if hdr.packet_type == PacketType::HandShake as u8 {
            let rsp = Self::decode_handshake_packet(&first_pkt)?;
            handshake_recved(self, &rsp.network_name)?;
            tracing::info!("handshake request: {:?}", HandshakeRequestDiagnostic(&rsp));
            self.record_control_rx(&rsp.network_name, first_pkt.buf_len() as u64);
            self.info = Some(rsp);
            self.is_client = Some(false);

            let send_digest = self.get_network_identity() == self.context.network_identity();
            self.send_handshake(send_digest, &self.get_network_identity().network_name)
                .await?;
        } else {
            return Err(Error::WaitRespError(format!(
                "unexpected packet type during handshake: {}",
                hdr.packet_type
            )));
        }

        self.liveness
            .set_remote_features(&self.info.as_ref().unwrap().features);

        if self.get_peer_id() == self.my_peer_id {
            Err(Error::WaitRespError("peer id conflict".to_owned()))
        } else {
            Ok(())
        }
    }

    #[tracing::instrument]
    pub async fn do_handshake_as_client(&mut self) -> Result<(), Error> {
        if self.is_secure_mode_enabled() {
            let noise = self.do_noise_handshake_as_client().await?;
            self.session_filter.set_session(noise.session.clone());
            self.session_filter.set_peer_id(noise.peer_id);

            let handshake_rsp = self.build_handshake_rsp(&noise);
            self.noise_handshake_result = Some(noise);
            self.info = Some(handshake_rsp);
            self.is_client = Some(true);
        } else {
            let network = self.context.network_identity();
            self.send_handshake(true, &network.network_name).await?;
            tracing::info!("waiting for handshake request from server");
            let rsp = self.wait_handshake_loop().await?;
            tracing::info!("handshake response: {:?}", HandshakeRequestDiagnostic(&rsp));
            self.info = Some(rsp);
            self.is_client = Some(true);
        }

        self.liveness
            .set_remote_features(&self.info.as_ref().unwrap().features);

        if self.get_peer_id() == self.my_peer_id {
            Err(Error::WaitRespError(
                "peer id conflict, are you connecting to yourself?".to_owned(),
            ))
        } else {
            Ok(())
        }
    }

    fn record_control_tx(&self, network_name: &str, bytes: u64) {
        self.context.record_control_tx(network_name, bytes);
    }

    fn record_control_rx(&self, network_name: &str, bytes: u64) {
        self.context.record_control_rx(network_name, bytes);
    }

    pub async fn start_recv_loop(&mut self, packet_recv_chan: PacketRecvChan) {
        let mut stream = self.recv.lock().await.take().unwrap();
        let sink = self.sink.clone();
        let sender = packet_recv_chan.clone();
        let close_event_notifier = self.close_event_notifier.clone();
        let ctrl_sender = self.ctrl_resp_sender.clone();
        let conn_info_for_instrument = self.get_conn_info();
        let context = self.context.clone();
        let ingress = PeerPacketIngress::Peer {
            peer_id: self.get_peer_id(),
            conn_id: self.conn_id,
            origin: self.origin,
        };
        let control_network_name = conn_info_for_instrument.network_name.clone();

        let is_foreign_network =
            conn_info_for_instrument.network_name != self.context.network_identity().network_name;
        let recv_limiter = self
            .context
            .recv_limiter(&conn_info_for_instrument.network_name, is_foreign_network);

        self.tasks.spawn(
            async move {
                tracing::info!("start recving peer conn packet");
                let mut task_ret = Ok(());
                while let Some(ret) = stream.next().await {
                    if ret.is_err() {
                        tracing::error!(error = ?ret, "peer conn recv error");
                        task_ret = Err(ret.err().unwrap());
                        break;
                    }

                    let mut zc_packet = ret.unwrap();
                    let buf_len = zc_packet.buf_len() as u64;
                    let limited_payload_len = data_packet_payload_len(&zc_packet);
                    let Some(peer_mgr_hdr) = zc_packet.mut_peer_manager_header() else {
                        tracing::error!(
                            packet_size = buf_len,
                            "unexpected packet: cannot decode peer manager hdr"
                        );
                        break;
                    };

                    if peer_mgr_hdr.packet_type == PacketType::Ping as u8 {
                        context.record_control_rx(&control_network_name, buf_len);
                        peer_mgr_hdr.packet_type = PacketType::Pong as u8;
                        if let Err(e) = sink.send(zc_packet).await {
                            tracing::error!(?e, "peer conn send req error");
                        } else {
                            context.record_control_tx(&control_network_name, buf_len);
                        }
                    } else if peer_mgr_hdr.packet_type == PacketType::Pong as u8 {
                        context.record_control_rx(&control_network_name, buf_len);
                        if let Err(e) = ctrl_sender.send(zc_packet) {
                            tracing::error!(?e, "peer conn send ctrl resp error");
                        }
                    } else if send_peer_packet_to_chan(&sender, zc_packet, ingress)
                        .await
                        .is_err()
                    {
                        break;
                    }

                    if let Some(payload_len) = limited_payload_len
                        && let Some(limiter) = recv_limiter.as_ref()
                    {
                        limiter.consume(payload_len).await;
                    }
                }

                tracing::info!("end recving peer conn packet");

                drop(sink);
                close_event_notifier.notify_close();

                task_ret
            }
            .instrument(
                tracing::info_span!("peer conn recv loop", conn_info = ?conn_info_for_instrument),
            ),
        );
    }

    pub fn start_pingpong(&mut self) {
        let mut pingpong = PeerConnPinger::new(
            self.my_peer_id,
            self.get_peer_id(),
            self.sink.clone(),
            self.ctrl_resp_sender.clone(),
            self.latency_stats.clone(),
            self.loss_rate_stats.clone(),
            self.throughput.clone(),
            self.context.clone(),
            self.get_conn_info().network_name,
            self.liveness.clone(),
        );

        let close_event_notifier = self.close_event_notifier.clone();

        self.tasks.spawn(async move {
            pingpong.pingpong().await;

            tracing::warn!(?pingpong, "pingpong task exit");

            close_event_notifier.notify_close();

            Ok(())
        });
    }

    pub async fn send_msg(&self, msg: ZCPacket) -> Result<(), Error> {
        Ok(self.sink.send(msg).await?)
    }

    pub fn get_peer_id(&self) -> PeerId {
        self.info.as_ref().unwrap().my_peer_id
    }

    pub fn get_network_identity(&self) -> NetworkIdentity {
        let info = self.info.as_ref().unwrap();
        let mut ret = NetworkIdentity {
            network_name: info.network_name.clone(),
            network_secret: None,
            network_secret_digest: Some([0u8; 32]),
        };
        ret.network_secret_digest
            .as_mut()
            .unwrap()
            .copy_from_slice(&info.network_secret_digest);
        ret
    }

    fn network_secret_digest_is_empty(network: &NetworkIdentity) -> bool {
        network
            .secret_digest()
            .as_ref()
            .is_none_or(|digest| digest.iter().all(|byte| *byte == 0))
    }

    fn matches_local_secret_proof(&self) -> bool {
        let Some(secret_proof) = self
            .noise_handshake_result
            .as_ref()
            .and_then(|noise| noise.client_secret_proof.as_ref())
        else {
            return false;
        };

        self.context
            .secret_proof(&secret_proof.challenge)
            .is_some_and(|mac| mac.verify_slice(&secret_proof.proof).is_ok())
    }

    pub fn matches_local_network_secret(&self) -> bool {
        if self.matches_local_secret_proof() {
            return true;
        }

        let my_identity = self.context.network_identity();
        let peer_identity = self.get_network_identity();

        !Self::network_secret_digest_is_empty(&my_identity)
            && !Self::network_secret_digest_is_empty(&peer_identity)
            && my_identity.secret_digest() == peer_identity.secret_digest()
    }

    pub fn get_close_notifier(&self) -> Arc<PeerConnCloseNotify> {
        self.close_event_notifier.clone()
    }

    pub fn get_stats(&self) -> PeerConnStats {
        PeerConnStats {
            latency_us: self.latency_stats.get_latency_us(),

            tx_bytes: self.throughput.tx_bytes(),
            rx_bytes: self.throughput.rx_bytes(),

            tx_packets: self.throughput.tx_packets(),
            rx_packets: self.throughput.rx_packets(),
        }
    }

    pub fn get_conn_info(&self) -> PeerConnInfo {
        let info = self.info.as_ref().unwrap();
        PeerConnInfo {
            conn_id: self.conn_id.to_string(),
            my_peer_id: self.my_peer_id,
            peer_id: self.get_peer_id(),
            features: info.features.clone(),
            tunnel: self.tunnel_info.clone(),
            stats: Some(self.get_stats()),
            loss_rate: (f64::from(self.loss_rate_stats.load(Ordering::Relaxed)) / 100.0) as f32,
            is_client: self.is_client.unwrap_or_default(),
            network_name: info.network_name.clone(),
            is_closed: self.close_event_notifier.is_closed(),
            noise_local_static_pubkey: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.local_static_pubkey.clone())
                .unwrap_or_default(),
            noise_remote_static_pubkey: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.remote_static_pubkey.clone())
                .unwrap_or_default(),
            secure_auth_level: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.secure_auth_level as i32)
                .unwrap_or_default(),
            peer_identity_type: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.peer_identity_type as i32)
                .unwrap_or(PeerIdentityType::Admin as i32),
        }
    }

    pub fn get_peer_identity_type(&self) -> PeerIdentityType {
        self.noise_handshake_result
            .as_ref()
            .map(|x| x.peer_identity_type)
            .unwrap_or(PeerIdentityType::Admin)
    }

    pub fn set_peer_id(&mut self, peer_id: PeerId) {
        if self.info.is_some() {
            panic!("set_peer_id should only be called before handshake");
        }
        self.my_peer_id = peer_id;
        self.session_filter.set_my_peer_id(peer_id);
    }

    pub fn get_my_peer_id(&self) -> PeerId {
        self.my_peer_id
    }
}

impl Drop for PeerConn {
    fn drop(&mut self) {
        // if someone drop a conn manually, the notifier is not called.
        self.close_event_notifier.notify_close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{Bytes, BytesMut};
    use hmac::Hmac;
    use sha2::Sha256;
    use std::{
        fmt::Write as _,
        sync::{
            Arc, Mutex as StdMutex,
            atomic::{AtomicU64, Ordering as AtomicOrdering},
        },
    };
    use tracing::{
        Event, Metadata, Subscriber,
        field::{Field, Visit},
        span::{Attributes, Id, Record},
    };
    use x25519_dalek::{PublicKey, StaticSecret};

    use crate::{
        packet::ZCPacketType,
        peers::{context::PeerContext, create_packet_recv_chan, test_support::NoopPeerContext},
        tunnel::ring::create_ring_tunnel_pair,
    };

    #[derive(Clone)]
    struct CaptureSubscriber {
        lines: Arc<StdMutex<Vec<String>>>,
        next_id: Arc<AtomicU64>,
    }

    impl CaptureSubscriber {
        fn new() -> Self {
            Self {
                lines: Arc::new(StdMutex::new(Vec::new())),
                next_id: Arc::new(AtomicU64::new(1)),
            }
        }

        fn captured(&self) -> String {
            self.lines.lock().unwrap().join("\n")
        }

        fn push(&self, line: String) {
            self.lines.lock().unwrap().push(line);
        }
    }

    #[derive(Clone)]
    struct RecordedProof {
        challenge: Vec<u8>,
        proof: Vec<u8>,
    }

    struct RecordingPeerContext {
        inner: NoopPeerContext,
        proofs: StdMutex<Vec<RecordedProof>>,
    }

    impl RecordingPeerContext {
        fn new(inner: NoopPeerContext) -> Self {
            Self {
                inner,
                proofs: StdMutex::new(Vec::new()),
            }
        }

        fn proofs(&self) -> Vec<RecordedProof> {
            self.proofs.lock().unwrap().clone()
        }
    }

    impl PeerContext for RecordingPeerContext {
        fn network_identity(&self) -> NetworkIdentity {
            self.inner.network_identity()
        }

        fn flags(&self) -> crate::proto::common::FlagsInConfig {
            self.inner.flags()
        }

        fn secure_mode(&self) -> Option<SecureModeConfig> {
            self.inner.secure_mode()
        }

        fn secret_proof(&self, challenge: &[u8]) -> Option<Hmac<Sha256>> {
            let mac = self.inner.secret_proof(challenge)?;
            self.proofs.lock().unwrap().push(RecordedProof {
                challenge: challenge.to_vec(),
                proof: mac.clone().finalize().into_bytes().to_vec(),
            });
            Some(mac)
        }
    }

    struct FieldVisitor(String);

    impl Visit for FieldVisitor {
        fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
            let _ = write!(self.0, " {}={value:?}", field.name());
        }
    }

    impl Subscriber for CaptureSubscriber {
        fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, attributes: &Attributes<'_>) -> Id {
            let mut visitor = FieldVisitor(String::new());
            attributes.record(&mut visitor);
            self.push(format!(
                "SPAN {}{}",
                attributes.metadata().name(),
                visitor.0
            ));
            Id::from_u64(self.next_id.fetch_add(1, AtomicOrdering::Relaxed))
        }

        fn record(&self, span: &Id, values: &Record<'_>) {
            let mut visitor = FieldVisitor(String::new());
            values.record(&mut visitor);
            self.push(format!("RECORD {span:?}{}", visitor.0));
        }

        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

        fn event(&self, event: &Event<'_>) {
            let mut visitor = FieldVisitor(String::new());
            event.record(&mut visitor);
            self.push(format!(
                "EVENT {} {}{}",
                event.metadata().level(),
                event.metadata().name(),
                visitor.0
            ));
        }

        fn enter(&self, _span: &Id) {}

        fn exit(&self, _span: &Id) {}
    }

    fn request_with_digest(digest: Vec<u8>) -> HandshakeRequest {
        HandshakeRequest {
            magic: MAGIC,
            my_peer_id: 17,
            version: VERSION,
            features: vec![LIVENESS_ECHO_FEATURE.to_string()],
            network_name: "diagnostic-network".to_string(),
            network_secret_digest: digest,
        }
    }

    fn base32_no_pad(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut output = String::new();
        let mut bits = 0u32;
        let mut bit_count = 0u8;
        for byte in bytes {
            bits = (bits << 8) | u32::from(*byte);
            bit_count += 8;
            while bit_count >= 5 {
                bit_count -= 5;
                output.push(ALPHABET[((bits >> bit_count) & 0x1f) as usize] as char);
            }
        }
        if bit_count != 0 {
            output.push(ALPHABET[((bits << (5 - bit_count)) & 0x1f) as usize] as char);
        }
        output
    }

    fn holds_bytes(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty()
            && haystack
                .windows(needle.len())
                .any(|window| window == needle)
    }

    fn assert_no_material(output: &str, material: &[u8], label: &str) {
        if material.is_empty() {
            return;
        }
        let lower = output.to_ascii_lowercase();
        let base64 = BASE64_STANDARD.encode(material);
        let base32 = base32_no_pad(material).to_ascii_lowercase();
        let hex: String = material.iter().map(|byte| format!("{byte:02x}")).collect();
        let hex_debug = format!("{material:02x?}").to_ascii_lowercase();
        let decimal = format!("{material:?}");
        let compact_output: String = output.chars().filter(|ch| !ch.is_whitespace()).collect();
        let compact_hex_debug: String =
            hex_debug.chars().filter(|ch| !ch.is_whitespace()).collect();
        let compact_decimal: String = decimal.chars().filter(|ch| !ch.is_whitespace()).collect();
        let json = serde_json::to_string(material).unwrap();
        let toml = toml::Value::Array(
            material
                .iter()
                .map(|byte| toml::Value::Integer(i64::from(*byte)))
                .collect(),
        )
        .to_string();
        let escaped = format!("{:?}", Bytes::copy_from_slice(material));
        let escaped = escaped
            .strip_prefix("b\"")
            .and_then(|value| value.strip_suffix('"'))
            .unwrap_or(&escaped);
        let nested_escaped = format!("{escaped:?}");
        let nested_escaped = nested_escaped
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .unwrap_or(&nested_escaped);

        assert!(
            !output.contains(&base64),
            "{label} contains base64 material"
        );
        assert!(!lower.contains(&base32), "{label} contains base32 material");
        assert!(
            !lower.contains(&hex),
            "{label} contains hexadecimal material"
        );
        assert!(
            !lower.contains(&hex_debug),
            "{label} contains hexadecimal Debug material"
        );
        assert!(
            !compact_output.contains(&compact_hex_debug),
            "{label} contains alternate hexadecimal Debug material"
        );
        assert!(
            !output.contains(&decimal),
            "{label} contains decimal material"
        );
        assert!(
            !compact_output.contains(&compact_decimal),
            "{label} contains alternate decimal material"
        );
        assert!(!output.contains(&json), "{label} contains JSON material");
        assert!(!output.contains(&toml), "{label} contains TOML material");
        assert!(
            !output.contains(escaped),
            "{label} contains escaped material"
        );
        assert!(
            !output.contains(nested_escaped),
            "{label} contains nested escaped material"
        );
        assert!(
            !holds_bytes(output.as_bytes(), material),
            "{label} contains raw material"
        );
    }

    fn matching_context() -> Arc<NoopPeerContext> {
        Arc::new(NoopPeerContext::new(NetworkIdentity::new(
            "diagnostic-network".to_string(),
            "synthetic-handshake-credential".to_string(),
        )))
    }

    fn secure_recording_context(peer_key: u8) -> Arc<RecordingPeerContext> {
        let private = StaticSecret::from([peer_key; 32]);
        let public = PublicKey::from(&private);
        let inner = NoopPeerContext::new(NetworkIdentity::new(
            "secure-diagnostic-network".to_string(),
            "synthetic-secure-credential".to_string(),
        ))
        .with_secure_mode(SecureModeConfig {
            enabled: true,
            local_private_key: Some(BASE64_STANDARD.encode(private.as_bytes())),
            local_public_key: Some(BASE64_STANDARD.encode(public.as_bytes())),
        });
        Arc::new(RecordingPeerContext::new(inner))
    }

    fn assert_safe_request_fields(output: &str, message: &str) {
        let line = output
            .lines()
            .find(|line| line.contains(message))
            .unwrap_or_else(|| panic!("the capture must contain {message}"));
        for field in [
            "magic",
            "my_peer_id",
            "version",
            "features",
            "network_name",
            "network_secret_digest",
            "<redacted>",
        ] {
            assert!(line.contains(field), "{message} must contain {field}");
        }
        assert!(line.contains("diagnostic-network"));
    }

    #[test]
    fn peer_conn_handshake_request_diagnostic_redacts_digest() {
        for digest in [
            Vec::new(),
            vec![0; 32],
            (0u8..32).map(|byte| byte.wrapping_mul(7)).collect(),
        ] {
            let request = request_with_digest(digest.clone());
            let encoded_before = request.encode_to_vec();
            let ordinary = format!("{:?}", HandshakeRequestDiagnostic(&request));
            let alternate = format!("{:#?}", HandshakeRequestDiagnostic(&request));

            for output in [&ordinary, &alternate] {
                for field in [
                    "magic",
                    "my_peer_id",
                    "version",
                    "features",
                    "network_name",
                    "network_secret_digest",
                    "diagnostic-network",
                ] {
                    assert!(output.contains(field));
                }
                if digest.is_empty() {
                    assert!(output.contains("network_secret_digest: None"));
                    assert!(!output.contains("<redacted>"));
                } else {
                    assert_no_material(output, &digest, "handshake request diagnostic");
                    assert!(output.contains("<redacted>"));
                }
            }

            assert_eq!(request.encode_to_vec(), encoded_before);
            assert_eq!(
                HandshakeRequest::decode(encoded_before.as_slice()).unwrap(),
                request
            );
        }
    }

    #[tokio::test]
    async fn peer_conn_handshake_events_and_nested_debug_redact_digest() {
        let capture = CaptureSubscriber::new();
        let guard = tracing::subscriber::set_default(capture.clone());
        let expected_digest = matching_context()
            .network_identity()
            .secret_digest()
            .unwrap();
        let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
        let store = Arc::new(PeerSessionStore::new());
        let mut client = PeerConn::new(1, matching_context(), client_tunnel, store.clone());
        let mut server = PeerConn::new(2, matching_context(), server_tunnel, store);

        let (client_result, server_result) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(()))
        );
        client_result.unwrap();
        server_result.unwrap();
        assert!(client.matches_local_network_secret());
        assert!(server.matches_local_network_secret());
        assert_eq!(
            client.info.as_ref().unwrap().network_secret_digest,
            expected_digest
        );
        assert_eq!(
            server.info.as_ref().unwrap().network_secret_digest,
            expected_digest
        );

        let ordinary = format!("{client:?}\n{server:?}");
        let alternate = format!("{client:#?}\n{server:#?}");
        for output in [&ordinary, &alternate] {
            assert!(output.contains("conn_id"));
            assert!(output.contains("my_peer_id"));
            assert!(output.contains("info: Some"));
            assert!(output.contains("diagnostic-network"));
            assert_no_material(output, &expected_digest, "populated PeerConn Debug");
            assert!(output.matches("<redacted>").count() >= 2);
        }

        let span = tracing::info_span!("populated_peer_conn", peer = tracing::field::Empty);
        span.record("peer", tracing::field::debug(&client));
        drop(span);
        drop(client);
        drop(server);
        drop(guard);

        let output = capture.captured();
        assert_no_material(&output, &expected_digest, "handshake tracing");
        assert_safe_request_fields(&output, "handshake request:");
        assert_safe_request_fields(&output, "handshake response:");
        assert!(output.contains("SPAN do_handshake_as_client"));
        assert!(output.contains("SPAN do_handshake_as_server_ext"));
        assert!(output.contains("SPAN populated_peer_conn"));
        assert!(output.contains("RECORD"));
    }

    #[tokio::test]
    async fn peer_conn_noise_handshake_diagnostics_exclude_sensitive_material() {
        let capture = CaptureSubscriber::new();
        let guard = tracing::subscriber::set_default(capture.clone());
        let client_context = secure_recording_context(1);
        let server_context = secure_recording_context(2);
        let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
        let mut client = PeerConn::new(
            1,
            client_context.clone(),
            client_tunnel,
            Arc::new(PeerSessionStore::new()),
        );
        let mut server = PeerConn::new(
            2,
            server_context.clone(),
            server_tunnel,
            Arc::new(PeerSessionStore::new()),
        );

        let (client_result, server_result) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(()))
        );
        client_result.unwrap();
        server_result.unwrap();
        assert_eq!(client.get_peer_id(), 2);
        assert_eq!(server.get_peer_id(), 1);
        assert_eq!(
            client.get_conn_info().network_name,
            "secure-diagnostic-network"
        );
        assert_eq!(
            server.get_conn_info().network_name,
            "secure-diagnostic-network"
        );
        assert_eq!(client.get_conn_info().features, [LIVENESS_ECHO_FEATURE]);
        assert_eq!(server.get_conn_info().features, [LIVENESS_ECHO_FEATURE]);

        let client_noise = client.noise_handshake_result.as_ref().unwrap();
        let server_noise = server.noise_handshake_result.as_ref().unwrap();
        assert_eq!(
            client_noise.secure_auth_level,
            SecureAuthLevel::NetworkSecretConfirmed
        );
        assert_eq!(
            server_noise.secure_auth_level,
            SecureAuthLevel::NetworkSecretConfirmed
        );
        assert_eq!(client_noise.peer_identity_type, PeerIdentityType::Admin);
        assert_eq!(server_noise.peer_identity_type, PeerIdentityType::Admin);
        assert_eq!(
            client_noise.remote_network_name,
            "secure-diagnostic-network"
        );
        assert_eq!(
            server_noise.remote_network_name,
            "secure-diagnostic-network"
        );
        assert_eq!(client_noise.remote_features, [LIVENESS_ECHO_FEATURE]);
        assert_eq!(server_noise.remote_features, [LIVENESS_ECHO_FEATURE]);
        assert!(!client_noise.local_static_pubkey.is_empty());
        assert!(!client_noise.remote_static_pubkey.is_empty());
        assert!(!server_noise.local_static_pubkey.is_empty());
        assert!(!server_noise.remote_static_pubkey.is_empty());

        let root_key = client_noise.session.root_key();
        assert_ne!(root_key, [0; 32]);
        assert_eq!(server_noise.session.root_key(), root_key);
        assert!(!client_noise.secret_digest.is_empty());
        assert_eq!(server_noise.secret_digest, client_noise.secret_digest);
        assert!(client_noise.client_secret_proof.is_none());
        let responder_proof = server_noise.client_secret_proof.as_ref().unwrap();
        assert!(!responder_proof.challenge.is_empty());
        assert!(!responder_proof.proof.is_empty());

        let client_proofs = client_context.proofs();
        let server_proofs = server_context.proofs();
        assert!(client_proofs.len() >= 2);
        assert!(server_proofs.len() >= 2);
        assert!(
            client_proofs
                .iter()
                .all(|proof| !proof.challenge.is_empty())
        );
        assert!(client_proofs.iter().all(|proof| !proof.proof.is_empty()));
        assert!(
            server_proofs
                .iter()
                .all(|proof| !proof.challenge.is_empty())
        );
        assert!(server_proofs.iter().all(|proof| !proof.proof.is_empty()));

        let ordinary = format!("{client:?}\n{server:?}");
        let alternate = format!("{client:#?}\n{server:#?}");
        let span = tracing::info_span!("populated_secure_peer_conn", peer = tracing::field::Empty);
        span.record("peer", tracing::field::debug(&client));
        drop(span);

        let mut materials = vec![
            ("network secret", b"synthetic-secure-credential".to_vec()),
            ("network digest", client_noise.secret_digest.clone()),
            ("session root", root_key.to_vec()),
            (
                "responder proof challenge",
                responder_proof.challenge.clone(),
            ),
            ("responder proof", responder_proof.proof.clone()),
            ("client static private key", vec![1; 32]),
            ("server static private key", vec![2; 32]),
        ];
        for (index, proof) in client_proofs.into_iter().enumerate() {
            materials.push((
                if index == 0 {
                    "client first proof challenge"
                } else {
                    "client later proof challenge"
                },
                proof.challenge,
            ));
            materials.push((
                if index == 0 {
                    "client first proof"
                } else {
                    "client later proof"
                },
                proof.proof,
            ));
        }
        for (index, proof) in server_proofs.into_iter().enumerate() {
            materials.push((
                if index == 0 {
                    "server first proof challenge"
                } else {
                    "server later proof challenge"
                },
                proof.challenge,
            ));
            materials.push((
                if index == 0 {
                    "server first proof"
                } else {
                    "server later proof"
                },
                proof.proof,
            ));
        }

        for (label, material) in &materials {
            assert_no_material(&ordinary, material, label);
            assert_no_material(&alternate, material, label);
        }

        drop(client);
        drop(server);
        drop(guard);
        let output = capture.captured();
        for (label, material) in &materials {
            assert_no_material(&output, material, label);
        }

        let send_events: Vec<_> = output
            .lines()
            .filter(|line| line.contains("send noise msg:"))
            .collect();
        assert_eq!(send_events.len(), 3);
        for expected in [
            "packet_type: NoiseHandshakeMsg1, from: 1, to: 0",
            "packet_type: NoiseHandshakeMsg2, from: 2, to: 1",
            "packet_type: NoiseHandshakeMsg3, from: 1, to: 2",
        ] {
            assert!(send_events.iter().any(|line| line.contains(expected)));
        }
        for line in &send_events {
            assert!(!line.contains("PeerConnNoiseMsg"));
            assert!(!line.contains("root_key_32"));
            assert!(!line.contains("secret_proof_32"));
            assert!(!line.contains("secret_digest"));
        }

        let response_events: Vec<_> = output
            .lines()
            .filter(|line| line.contains("build_handshake_rsp:"))
            .collect();
        assert_eq!(response_events.len(), 2);
        for peer_id in [1, 2] {
            let expected = format!("peer_id: {peer_id}");
            assert!(response_events.iter().any(|line| line.contains(&expected)));
        }
        for line in &response_events {
            assert!(line.contains("secure_auth_level: NetworkSecretConfirmed"));
            assert!(line.contains("peer_identity_type: Admin"));
            assert!(line.contains("remote_network_name: \"secure-diagnostic-network\""));
            assert!(line.contains("remote_features: [\"liveness-echo-v1\"]"));
            for omitted in [
                "NoiseHandshakeResult",
                "session",
                "secret_digest",
                "client_secret_proof",
                "static_pubkey",
                "root_key",
            ] {
                assert!(!line.contains(omitted));
            }
        }

        let initiator_span = output
            .lines()
            .find(|line| line.contains("SPAN apply_initiator_action"))
            .expect("the initiator action span must be captured");
        for field in [
            "key=SessionKey",
            "action=Create",
            "b_session_generation",
            "initial_epoch",
            "send_algorithm=\"aes-gcm\"",
            "recv_algorithm=\"aes-gcm\"",
            "peer_static_pubkey=Some",
        ] {
            assert!(
                initiator_span.contains(field),
                "the span must contain {field}"
            );
        }
        assert!(!initiator_span.contains("root_key_32"));
        assert!(output.contains("SPAN populated_secure_peer_conn"));
        assert!(output.contains("RECORD"));
    }

    async fn captured_wait_error(packet: ZCPacket) -> (String, String) {
        let capture = CaptureSubscriber::new();
        let guard = tracing::subscriber::set_default(capture.clone());
        let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
        let store = Arc::new(PeerSessionStore::new());
        let client = PeerConn::new(1, matching_context(), client_tunnel, store.clone());
        let server = PeerConn::new(2, matching_context(), server_tunnel, store);

        client.sink.send(packet).await.unwrap();
        crate::foundation::time::sleep(Duration::from_millis(20)).await;
        drop(client);
        let error = timeout(Duration::from_secs(2), server.wait_handshake_loop())
            .await
            .expect("the receive error must finish")
            .expect_err("the malformed handshake must fail")
            .to_string();
        drop(server);
        drop(guard);
        (error, capture.captured())
    }

    #[tokio::test]
    async fn peer_conn_handshake_error_diagnostics_redact_packet_payload() {
        let material = b"digest-\"quoted\"\\path-\x00-escaped-material";
        let request = request_with_digest(material.to_vec());

        let mut wrong_type = ZCPacket::new_with_payload(&request.encode_to_vec());
        wrong_type.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        let (error, output) = captured_wait_error(wrong_type).await;
        assert!(output.contains("unexpected packet type"));
        assert_no_material(&output, material, "wrong-type warning");
        assert_no_material(&error, material, "wrong-type returned error");
        assert!(output.contains("packet size"));
        assert!(error.contains("conn closed during wait handshake response"));

        let short_material = b"\"\\\x00";
        let missing_header =
            ZCPacket::new_from_buf(BytesMut::from(short_material.as_slice()), ZCPacketType::NIC);
        let (error, output) = captured_wait_error(missing_header).await;
        assert!(output.contains("cannot decode peer manager hdr"));
        assert!(output.contains("packet size"));
        assert!(error.contains("conn closed during wait handshake response"));
        assert_no_material(&output, short_material, "missing-header warning");
        assert_no_material(&error, short_material, "missing-header returned error");

        let mut malformed = ZCPacket::new_with_payload(material);
        malformed.fill_peer_manager_hdr(1, 2, PacketType::HandShake as u8);
        let (error, output) = captured_wait_error(malformed).await;
        assert!(output.contains("decode handshake response error"));
        assert!(error.contains("conn closed during wait handshake response"));
        assert_no_material(&output, material, "malformed-packet warning");
        assert_no_material(&error, material, "malformed-packet returned error");
    }

    #[tokio::test]
    async fn peer_conn_handshake_receive_error_diagnostic_redacts_packet_payload() {
        let capture = CaptureSubscriber::new();
        let guard = tracing::subscriber::set_default(capture.clone());
        let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
        let store = Arc::new(PeerSessionStore::new());
        let mut client = PeerConn::new(1, matching_context(), client_tunnel, store.clone());
        let mut server = PeerConn::new(2, matching_context(), server_tunnel, store);
        let (client_result, server_result) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(()))
        );
        client_result.unwrap();
        server_result.unwrap();

        let material = b"\"\\\x00";
        let packet = ZCPacket::new_from_buf(BytesMut::from(material.as_slice()), ZCPacketType::NIC);
        let (packet_sender, _packet_receiver) = create_packet_recv_chan();
        server.start_recv_loop(packet_sender).await;
        client.sink.send(packet).await.unwrap();
        timeout(Duration::from_secs(2), server.tasks.join_next())
            .await
            .expect("the receive task must finish")
            .expect("the receive task must exist")
            .expect("the receive task must not panic")
            .expect("the missing header ends without a tunnel error");
        drop(client);
        drop(server);
        drop(guard);

        let output = capture.captured();
        assert!(output.contains("unexpected packet: cannot decode peer manager hdr"));
        assert!(output.contains("packet_size="));
        assert_no_material(&output, material, "post-handshake receive error");
    }
}
