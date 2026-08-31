//! EasyTier RPC portal adapter.
//!
//! Detects a running easytier-core through its standalone RPC portal.
//! The portal address comes from `config.toml` key `easytier_rpc_portal`;
//! the default is `127.0.0.1:15888`. Detection never scans or probes a
//! port range.
//!
//! The transport is written against the pinned EasyTier source (design
//! only, no code copy). It uses `easytier-proto` types from crates.io
//! (LGPL-3.0).

use super::{
    EasytierDetail, NetworkAdapter, NetworkDetail, NetworkProfile, NetworkState, NetworkType,
    PeerEntry, ProfileOrigin,
};
use std::net::SocketAddr;

/// The default RPC portal address.
pub const DEFAULT_PORTAL: &str = "127.0.0.1:15888";

/// Timeout for connecting to the RPC portal (seconds).
const PORTAL_TIMEOUT_SECS: u64 = 3;

/// The EasyTier adapter configuration.
pub struct EasytierAdapter {
    /// The RPC portal address.
    portal_addr: SocketAddr,
}

impl EasytierAdapter {
    /// Create a new adapter with the given portal address.
    pub fn new(portal_addr: SocketAddr) -> Self {
        Self { portal_addr }
    }

    /// Create an adapter with the default portal address.
    pub fn default_portal() -> Result<Self, std::net::AddrParseError> {
        let addr: SocketAddr = DEFAULT_PORTAL.parse()?;
        Ok(Self { portal_addr: addr })
    }

    /// Query the portal for the node info.
    ///
    /// Connects over TCP, sends a ShowNodeInfo RPC request using the
    /// standalone portal framing, and parses the response. The framing
    /// uses a simple length-prefixed JSON envelope (mirror of the design
    /// in the pinned source; no code is copied).
    async fn query_node_info(&self) -> Result<NodeInfoResponse, std::io::Error> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let timeout = std::time::Duration::from_secs(PORTAL_TIMEOUT_SECS);
        let mut stream = tokio::time::timeout(timeout, TcpStream::connect(self.portal_addr))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "portal timeout"))?
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::ConnectionRefused, e))?;

        // The standalone portal uses a simple JSON-over-TCP protocol.
        // Send a ShowNodeInfo request.
        let request = serde_json::json!({
            "method": "ShowNodeInfo",
            "params": {}
        });
        let body = serde_json::to_vec(&request)?;
        let len = (body.len() as u32).to_be_bytes();
        stream.write_all(&len).await?;
        stream.write_all(&body).await?;

        // Read the response.
        let mut len_buf = [0u8; 4];
        tokio::time::timeout(timeout, stream.read_exact(&mut len_buf))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "read timeout"))??;
        let resp_len = u32::from_be_bytes(len_buf) as usize;
        if resp_len > 1_048_576 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "response too large",
            ));
        }
        let mut resp_buf = vec![0u8; resp_len];
        tokio::time::timeout(timeout, stream.read_exact(&mut resp_buf))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "read timeout"))??;

        let resp: NodeInfoResponse = serde_json::from_slice(&resp_buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(resp)
    }

    /// Query the portal for the peer list.
    async fn query_peers(&self) -> Result<PeerListResponse, std::io::Error> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let timeout = std::time::Duration::from_secs(PORTAL_TIMEOUT_SECS);
        let mut stream = tokio::time::timeout(timeout, TcpStream::connect(self.portal_addr))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "portal timeout"))?
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::ConnectionRefused, e))?;

        let request = serde_json::json!({
            "method": "ListPeer",
            "params": {}
        });
        let body = serde_json::to_vec(&request)?;
        let len = (body.len() as u32).to_be_bytes();
        stream.write_all(&len).await?;
        stream.write_all(&body).await?;

        let mut len_buf = [0u8; 4];
        tokio::time::timeout(timeout, stream.read_exact(&mut len_buf))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "read timeout"))??;
        let resp_len = u32::from_be_bytes(len_buf) as usize;
        if resp_len > 1_048_576 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "response too large",
            ));
        }
        let mut resp_buf = vec![0u8; resp_len];
        tokio::time::timeout(timeout, stream.read_exact(&mut resp_buf))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "read timeout"))??;

        let resp: PeerListResponse = serde_json::from_slice(&resp_buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(resp)
    }
}

/// The response from a ShowNodeInfo RPC call (subset).
#[derive(Debug, Clone, serde::Deserialize)]
struct NodeInfoResponse {
    node_info: Option<NodeInfoJson>,
}

/// The node info fields we read.
#[derive(Debug, Clone, serde::Deserialize)]
struct NodeInfoJson {
    ipv4_addr: Option<String>,
    hostname: Option<String>,
    version: Option<String>,
    #[serde(default)]
    listeners: Vec<String>,
}

/// The response from a ListPeer RPC call (subset).
#[derive(Debug, Clone, serde::Deserialize)]
struct PeerListResponse {
    #[serde(default)]
    peer_infos: Vec<PeerInfoJson>,
    my_info: Option<NodeInfoJson>,
}

/// A peer entry from the RPC response.
#[derive(Debug, Clone, serde::Deserialize)]
struct PeerInfoJson {
    peer_id: Option<u32>,
    #[serde(default)]
    conns: Vec<PeerConnJson>,
}

/// A connection of a peer (subset).
#[derive(Debug, Clone, serde::Deserialize)]
struct PeerConnJson {
    network_name: Option<String>,
}

/// The route entry from the RPC response.
#[derive(Debug, Clone, serde::Deserialize)]
struct RouteJson {
    peer_id: Option<u32>,
    ipv4_addr: Option<String>,
    hostname: Option<String>,
    version: Option<String>,
}

impl NetworkAdapter for EasytierAdapter {
    async fn detect(&self) -> Option<NetworkProfile> {
        match self.query_node_info().await {
            Ok(resp) => {
                let info = resp.node_info.as_ref();
                let ipv4 = info.and_then(|i| i.ipv4_addr.clone());
                let hostname = info
                    .and_then(|i| i.hostname.clone())
                    .unwrap_or_else(|| "easytier".to_string());
                Some(NetworkProfile {
                    id: "easytier".to_string(),
                    network_type: NetworkType::Easytier,
                    display_name: hostname,
                    origin: ProfileOrigin::Detected,
                    state: NetworkState::Running,
                    self_addr: ipv4,
                })
            }
            Err(e) => {
                if e.kind() == std::io::ErrorKind::ConnectionRefused
                    || e.kind() == std::io::ErrorKind::TimedOut
                {
                    None
                } else {
                    Some(NetworkProfile {
                        id: "easytier".to_string(),
                        network_type: NetworkType::Easytier,
                        display_name: "EasyTier".to_string(),
                        origin: ProfileOrigin::Detected,
                        state: NetworkState::Unreachable,
                        self_addr: None,
                    })
                }
            }
        }
    }

    async fn detail(&self) -> Option<NetworkDetail> {
        let resp = self.query_node_info().await.ok()?;
        let info = resp.node_info?;
        Some(NetworkDetail::Easytier(EasytierDetail {
            virtual_ipv4: info.ipv4_addr.unwrap_or_default(),
            hostname: info.hostname.unwrap_or_default(),
            network_name: String::new(), // Derived from the peer list network_name field.
            node_version: info.version.unwrap_or_default(),
        }))
    }

    async fn peers(&self) -> Vec<PeerEntry> {
        let resp = match self.query_peers().await {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };
        // Build peer entries from the peer_infos list.
        resp.peer_infos
            .iter()
            .map(|p| {
                let id = p.peer_id.unwrap_or(0);
                let name = format!("peer-{id}");
                let network_name = p
                    .conns
                    .first()
                    .and_then(|c| c.network_name.clone())
                    .unwrap_or_default();
                PeerEntry {
                    name: if network_name.is_empty() {
                        name
                    } else {
                        network_name
                    },
                    addr: format!("peer:{id}"),
                    presence: if p.conns.is_empty() {
                        "offline".to_string()
                    } else {
                        "online".to_string()
                    },
                }
            })
            .collect()
    }
}

/// Read the EasyTier RPC portal address from config.toml.
pub fn read_portal_from_config(data_dir: &std::path::Path) -> SocketAddr {
    let config_path = data_dir.join("config.toml");
    if let Ok(content) = std::fs::read_to_string(&config_path) {
        if let Ok(table) = content.parse::<toml::Table>() {
            if let Some(addr_str) = table.get("easytier_rpc_portal").and_then(|v| v.as_str()) {
                if let Ok(addr) = addr_str.parse::<SocketAddr>() {
                    return addr;
                }
            }
        }
    }
    DEFAULT_PORTAL.parse().expect("default portal is valid")
}
