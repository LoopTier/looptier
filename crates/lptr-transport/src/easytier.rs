//! Embedded EasyTier stack via the easytier-ffi crate.
//!
//! Each `EasytierNode` owns one no-TUN instance started through the
//! easytier-ffi `run_network_instance` API. The instance runs entirely
//! in userspace: no TUN device, no root, no external daemon.

#![cfg(feature = "net-easytier")]

use crate::TransportError;
use crate::stack::{NetworkStack, OverlayPeer, StackState};
use std::ffi::{CStr, CString};
use std::net::IpAddr;
use std::os::raw::c_char;

// ---------------------------------------------------------------------------
// EasytierNode
// ---------------------------------------------------------------------------

/// One embedded EasyTier instance.
///
/// The instance is started through the easytier-ffi global context and
/// identified by its `inst_name`. The instance runs a no-TUN smoltcp
/// stack so it needs no root or kernel modules.
pub struct EasytierNode {
    /// The instance name (matches the TOML `inst_name`).
    inst_name: String,
}

impl EasytierNode {
    /// Start a new embedded EasyTier instance.
    ///
    /// The `secret` is passed in memory to the TOML config. The caller
    /// stores the secret on disk separately (mode 0600).
    pub fn join(
        inst_name: &str,
        network_name: &str,
        secret: &str,
        peer_url: Option<&str>,
        virtual_addr: Option<&str>,
    ) -> Result<Self, TransportError> {
        let peer_line = match peer_url {
            Some(url) => format!("peer = [\"{url}\"]"),
            None => String::new(),
        };
        let addr_line = match virtual_addr {
            Some(addr) if addr != "auto" => format!("ipv4 = \"{addr}\""),
            _ => String::new(),
        };

        let toml = format!(
            r#"inst_name = "{inst_name}"
network_name = "{network_name}"
network_secret = "{secret}"
{peer_line}
{addr_line}

[flags]
no_tun = true
use_smoltcp = true
"#,
        );

        let c_cfg = CString::new(toml.as_str()).map_err(|_| TransportError::Io {
            context: "easytier config".to_string(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in config"),
        })?;

        // SAFETY: the CString is valid for the call duration. The
        // function writes to thread-local error state on failure.
        let rc = unsafe { easytier_ffi::run_network_instance(c_cfg.as_ptr()) };
        if rc != 0 {
            let msg = last_ffi_error();
            return Err(TransportError::Io {
                context: "start easytier instance".to_string(),
                source: std::io::Error::other(msg),
            });
        }

        Ok(Self {
            inst_name: inst_name.to_string(),
        })
    }

    /// Collect the instance info JSON for this instance.
    fn collect_info(&self) -> Option<serde_json::Value> {
        let mut pairs = vec![
            easytier_ffi::KeyValuePair {
                key: std::ptr::null(),
                value: std::ptr::null(),
            };
            64
        ];
        // SAFETY: the pairs buffer is valid for the specified count.
        let count = unsafe { easytier_ffi::collect_network_infos(pairs.as_mut_ptr(), pairs.len()) };
        if count < 0 {
            return None;
        }
        let mut result = None;
        for kv in pairs.iter().take(count as usize) {
            if kv.key.is_null() || kv.value.is_null() {
                continue;
            }
            let key = unsafe { CStr::from_ptr(kv.key) }
                .to_string_lossy()
                .into_owned();
            if key == self.inst_name {
                let value_str = unsafe { CStr::from_ptr(kv.value) }
                    .to_string_lossy()
                    .into_owned();
                result = serde_json::from_str(&value_str).ok();
            }
        }
        // Free the strings.
        for kv in pairs.iter().take(count as usize) {
            if !kv.key.is_null() {
                easytier_ffi::free_string(kv.key);
            }
            if !kv.value.is_null() {
                easytier_ffi::free_string(kv.value);
            }
        }
        result
    }
}

impl NetworkStack for EasytierNode {
    fn state(&self) -> crate::stack::BoxFut<'_, StackState> {
        Box::pin(async move {
            match self.collect_info() {
                Some(_info) => StackState::Joined,
                None => StackState::Connecting,
            }
        })
    }

    fn self_addrs(&self) -> crate::stack::BoxFut<'_, Vec<IpAddr>> {
        Box::pin(async move {
            let info = match self.collect_info() {
                Some(v) => v,
                None => return Vec::new(),
            };
            let mut addrs = Vec::new();
            if let Some(ip_str) = info.get("virtual_ipv4").and_then(|v| v.as_str())
                && let Ok(ip) = ip_str.parse()
            {
                addrs.push(ip);
            }
            addrs
        })
    }

    fn peers(&self) -> crate::stack::BoxFut<'_, Vec<OverlayPeer>> {
        Box::pin(async move {
            let info = match self.collect_info() {
                Some(v) => v,
                None => return Vec::new(),
            };
            let mut result = Vec::new();
            if let Some(peers) = info.get("peers").and_then(|v| v.as_array()) {
                for peer in peers {
                    let name = peer
                        .get("hostname")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let addr = peer
                        .get("ipv4_addr")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let online = peer
                        .get("cost")
                        .and_then(|v| v.as_i64())
                        .map(|c| c < 1000)
                        .unwrap_or(false);
                    result.push(OverlayPeer {
                        name,
                        address: addr,
                        presence: if online { "online" } else { "offline" }.to_string(),
                    });
                }
            }
            result
        })
    }

    fn dial(&self, _addr: &str, _port: u16) -> crate::stack::BoxFut<'_, crate::stack::ConnResult> {
        Box::pin(async move {
            // The data-plane session dial is wired in a later task.
            Err(TransportError::Io {
                context: "easytier dial".to_string(),
                source: std::io::Error::other("not yet wired"),
            })
        })
    }

    fn listen(&self, _port: u16) -> crate::stack::BoxFut<'_, crate::stack::ConnResult> {
        Box::pin(async move {
            Err(TransportError::Io {
                context: "easytier listen".to_string(),
                source: std::io::Error::other("not yet wired"),
            })
        })
    }

    fn close(&self) -> crate::stack::BoxFut<'_, ()> {
        Box::pin(async move {
            let c_name = match CString::new(self.inst_name.as_str()) {
                Ok(c) => c,
                Err(_) => return,
            };
            let ptrs: [*const c_char; 1] = [c_name.as_ptr()];
            // SAFETY: the pointer is a valid CString for the call.
            unsafe {
                easytier_ffi::delete_network_instance(ptrs.as_ptr(), 1);
            }
        })
    }
}

impl Drop for EasytierNode {
    fn drop(&mut self) {
        let c_name = match CString::new(self.inst_name.as_str()) {
            Ok(c) => c,
            Err(_) => return,
        };
        let ptrs: [*const c_char; 1] = [c_name.as_ptr()];
        unsafe {
            easytier_ffi::delete_network_instance(ptrs.as_ptr(), 1);
        }
    }
}

/// Read the last FFI error message.
fn last_ffi_error() -> String {
    let mut ptr: *const c_char = std::ptr::null();
    // SAFETY: the pointer receives a library-owned string.
    unsafe { easytier_ffi::get_error_msg(&mut ptr) };
    if ptr.is_null() {
        return "unknown error".to_string();
    }
    let msg = unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned();
    easytier_ffi::free_string(ptr);
    msg
}
