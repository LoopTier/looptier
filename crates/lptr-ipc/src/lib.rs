//! IPC message types between the `lptr` client and the daemon.
//!
//! This is a walking skeleton. Only the `get-self` request exists. The full
//! IPC contract (framing, error envelope, Unix socket transport) comes with
//! a later feature.

use serde::{Deserialize, Serialize};

/// A request from the client to the daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcRequest {
    /// Request the local device identity.
    GetSelf,
}

/// A reply from the daemon to the client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcReply {
    /// The local device identity.
    SelfInfo(SelfInfo),

    /// An error from the daemon.
    Error(String),
}

/// The fields returned by `point self`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfInfo {
    /// The full 52-character Device ID.
    pub device_id: String,

    /// The display name.
    pub display_name: String,

    /// The public key as a lowercase base32 string (no padding).
    pub public_key: String,

    /// Whether this device can control others.
    pub can_control: bool,

    /// Whether this device can be controlled by others.
    pub can_be_controlled: bool,

    /// The capability list. Empty until capabilities are implemented.
    pub capabilities: Vec<String>,
}
