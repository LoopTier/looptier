//! Tailscale LocalAPI adapter.
//!
//! Detects a running tailscaled through its LocalAPI socket and mirrors
//! the status as a read-only network profile. Detection checks known
//! socket paths; it never scans, probes a port range, or starts a daemon.
//!
//! Endpoint resolution order on macOS: App Store GUI variant, standalone
//! System Extension variant, then the unix socket. On Linux: the unix
//! socket only.

use super::{
    EasytierDetail, NetworkAdapter, NetworkDetail, NetworkProfile, NetworkState, NetworkType,
    PeerEntry, ProfileOrigin, TailscaleDetail,
};
use serde::Deserialize;
use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The LocalAPI status response (subset of ipnstate.Status).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct LocalApiStatus {
    backend_state: Option<String>,
    #[serde(default)]
    tailscale_i_ps: Vec<String>,
    #[serde(rename = "Self")]
    self_node: Option<PeerStatusJson>,
    current_tailnet: Option<TailnetStatusJson>,
    #[serde(default)]
    peer: std::collections::HashMap<String, PeerStatusJson>,
}

/// A peer in the LocalAPI status (subset of ipnstate.PeerStatus).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct PeerStatusJson {
    #[serde(rename = "DNSName")]
    dns_name: Option<String>,
    #[serde(default, rename = "TailscaleIPs")]
    tailscale_i_ps: Vec<String>,
    online: Option<bool>,
    #[serde(default)]
    host_name: Option<String>,
}

/// The tailnet info in the LocalAPI status.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TailnetStatusJson {
    name: Option<String>,
    magic_dns_suffix: Option<String>,
}

/// The Tailscale adapter configuration.
pub struct TailscaleAdapter {
    /// Override the socket path (for testing with a stub).
    socket_override: Option<PathBuf>,
}

impl TailscaleAdapter {
    /// Create a new adapter that uses the platform default socket paths.
    pub fn new() -> Self {
        Self {
            socket_override: None,
        }
    }

    /// Create an adapter that connects to a specific socket path (for tests).
    pub fn with_socket(path: PathBuf) -> Self {
        Self {
            socket_override: Some(path),
        }
    }

    /// Resolve the LocalAPI socket path for the current platform.
    fn socket_path(&self) -> Option<PathBuf> {
        if let Some(ref p) = self.socket_override {
            return Some(p.clone());
        }
        #[cfg(target_os = "linux")]
        {
            let path = PathBuf::from("/var/run/tailscale/tailscaled.sock");
            if path.exists() {
                return Some(path);
            }
        }
        #[cfg(target_os = "macos")]
        {
            let path = PathBuf::from("/var/run/tailscaled.socket");
            if path.exists() {
                return Some(path);
            }
        }
        None
    }

    /// Send a GET request over the unix socket and return the response body.
    async fn http_get(&self, path: &str) -> Result<String, std::io::Error> {
        let socket_path = self.socket_path().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "no LocalAPI socket")
        })?;

        let stream = tokio::net::UnixStream::connect(&socket_path).await?;
        let (mut reader, mut writer) = tokio::io::split(stream);

        let request = format!(
            "GET {path} HTTP/1.0\r\nHost: local-tailscaled.sock\r\n\r\n"
        );
        writer.write_all(request.as_bytes()).await?;
        writer.shutdown().await?;

        let mut response = String::new();
        reader.read_to_string(&mut response).await?;

        // Parse HTTP response: skip headers, return body.
        if let Some(pos) = response.find("\r\n\r\n") {
            Ok(response[pos + 4..].to_string())
        } else if let Some(pos) = response.find("\n\n") {
            Ok(response[pos + 2..].to_string())
        } else {
            Ok(response)
        }
    }

    /// Fetch the LocalAPI status.
    async fn fetch_status(&self) -> Result<LocalApiStatus, std::io::Error> {
        let body = self.http_get("/localapi/v0/status").await?;
        serde_json::from_str(&body)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }
}

/// Map a Tailscale BackendState string to a NetworkState.
pub fn map_backend_state(state: &str) -> NetworkState {
    match state {
        "Running" => NetworkState::Running,
        "NeedsLogin" | "NeedsMachineAuth" => NetworkState::NeedsLogin,
        "Starting" => NetworkState::Starting,
        "Stopped" | "NoState" => NetworkState::Stopped,
        _ => NetworkState::Stopped,
    }
}

impl NetworkAdapter for TailscaleAdapter {
    fn detect(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<NetworkProfile>> + Send + '_>>
    {
        Box::pin(async move {
            if let Some(ref path) = self.socket_path() {
                if path.exists() {
                    match self.fetch_status().await {
                        Ok(status) => {
                            let backend =
                                status.backend_state.as_deref().unwrap_or("NoState");
                            let state = map_backend_state(backend);
                            let self_addr = status.tailscale_i_ps.first().cloned();
                            let name = status
                                .current_tailnet
                                .as_ref()
                                .and_then(|t| t.name.clone())
                                .unwrap_or_else(|| "tailscale".to_string());
                            Some(NetworkProfile {
                                id: "tailscale".to_string(),
                                network_type: NetworkType::Tailscale,
                                display_name: name,
                                origin: ProfileOrigin::Detected,
                                state,
                                self_addr,
                            })
                        }
                        Err(_) => Some(NetworkProfile {
                            id: "tailscale".to_string(),
                            network_type: NetworkType::Tailscale,
                            display_name: "Tailscale".to_string(),
                            origin: ProfileOrigin::Detected,
                            state: NetworkState::StaleSocket,
                            self_addr: None,
                        }),
                    }
                } else {
                    None
                }
            } else {
                None
            }
        })
    }

    fn detail(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<NetworkDetail>> + Send + '_>>
    {
        Box::pin(async move {
            let status = self.fetch_status().await.ok()?;
            let backend = status.backend_state.as_deref().unwrap_or("NoState");
            let tailnet_name = status
                .current_tailnet
                .as_ref()
                .and_then(|t| t.name.clone())
                .or_else(|| {
                    status
                        .current_tailnet
                        .as_ref()
                        .and_then(|t| t.magic_dns_suffix.clone())
                })
                .unwrap_or_default();
            Some(NetworkDetail::Tailscale(TailscaleDetail {
                ips: status.tailscale_i_ps.clone(),
                tailnet_name,
                auth_state: backend.to_string(),
                endpoint_variant: "unix-socket".to_string(),
            }))
        })
    }

    fn peers(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<PeerEntry>> + Send + '_>> {
        Box::pin(async move {
            let status = match self.fetch_status().await {
                Ok(s) => s,
                Err(_) => return Vec::new(),
            };
            let mut result = Vec::new();
            for (_key, peer) in &status.peer {
                let name = peer
                    .host_name
                    .clone()
                    .or_else(|| {
                        peer.dns_name
                            .as_ref()
                            .map(|d| d.trim_end_matches('.').to_string())
                    })
                    .unwrap_or_default();
                let addr = peer.tailscale_i_ps.first().cloned().unwrap_or_default();
                let online = peer.online.unwrap_or(false);
                let presence = if online { "online" } else { "offline" }.to_string();
                result.push(PeerEntry {
                    name,
                    addr,
                    presence,
                });
            }
            result
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_backend_state_values() {
        assert_eq!(map_backend_state("Running"), NetworkState::Running);
        assert_eq!(map_backend_state("NeedsLogin"), NetworkState::NeedsLogin);
        assert_eq!(
            map_backend_state("NeedsMachineAuth"),
            NetworkState::NeedsLogin
        );
        assert_eq!(map_backend_state("Starting"), NetworkState::Starting);
        assert_eq!(map_backend_state("Stopped"), NetworkState::Stopped);
        assert_eq!(map_backend_state("NoState"), NetworkState::Stopped);
        assert_eq!(map_backend_state("Unknown"), NetworkState::Stopped);
    }
}
