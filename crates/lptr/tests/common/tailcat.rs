//! The relay fixture of the Tailcat CLI tests.
//!
//! The fixture starts the test relay server of the overlay in the test
//! process, on the loopback address. It also serves a relay map with the
//! region of that server. A Service of a test gets both addresses
//! through the test variables of the test build. No test therefore
//! reaches a public relay server or the public relay map.

#![allow(dead_code)]

use super::{ServiceProcess, ServiceProcessBuilder};
use lptr_transport::tailcat::{MAP_URL_VAR, RELAY_VAR};
use std::ffi::CStr;
use std::io::{BufRead, BufReader, Write};
use std::os::raw::{c_char, c_int};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

// SAFETY: these functions are exports of the overlay file
// `go/looptier_tailcat_testhooks.go` of the transport crate. Each one
// takes C strings that end with a NUL byte, and buffers with their
// length. It writes at most that length into a buffer. The tests of this crate turn the test hooks of the
// transport crate on, so the archive holds each export.
unsafe extern "C" {
    fn TailcatTestRelayStart(
        listen: *const c_char,
        region_out: *mut c_char,
        region_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatTestRelaySetDown(port: c_int, down: c_int) -> c_int;
    fn TailcatTestRelayStop(port: c_int) -> c_int;
    fn TailcatTestRelayRestart(port: c_int, err_out: *mut c_char, err_len: c_int) -> c_int;
}

/// The size of each text buffer of a call.
const TEXT_BUFFER: usize = 4096;

/// The host name of a relay server of the user in the tests.
///
/// The certificate of the test relay server names `*.example.com`. The
/// pin of the region also checks the host name, so the name must be in
/// that certificate. The test variable keeps the loopback address of
/// the test relay server. The dial therefore runs no lookup of the name.
pub const OWN_RELAY_HOST: &str = "relay.example.com";

/// The prefix of a tunnel address: `fd7a:115c:a1e0::/48`.
pub const TUNNEL_PREFIX: [u16; 3] = [0xfd7a, 0x115c, 0xa1e0];

/// The text of a NUL-terminated buffer.
fn text_of(buf: &[u8]) -> String {
    CStr::from_bytes_until_nul(buf)
        .map(|text| text.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The test relay server and its relay map.
///
/// The drop stops neither: both live until the end of the test process.
/// [`TestRelay::stop`] takes both down.
pub struct TestRelay {
    /// The JSON text of the relay region of the server.
    region: String,
    /// The TCP port of the relay server.
    port: c_int,
    /// The address of the relay map.
    map_url: String,
    /// True after the stop. The map server then closes each connection
    /// with no answer.
    down: Arc<AtomicBool>,
    /// The count of the connections that the map server took, also
    /// while it is down.
    fetches: Arc<AtomicUsize>,
}

impl TestRelay {
    /// Start the test relay server and the server of its relay map.
    pub fn start() -> Self {
        Self::start_with(false)
    }

    /// Start the test relay server and a relay map of two regions.
    ///
    /// The second region names the same server with another host name
    /// and another region number. The certificate of the server names
    /// `*.example.com`, so a tunnel through each region works.
    pub fn start_two_regions() -> Self {
        Self::start_with(true)
    }

    /// Start the test relay server and the server of its relay map, with
    /// a second region when `two` is set.
    ///
    /// The server runs in the Go runtime of the test process. The call
    /// therefore first prepares the signal handlers of the process
    /// ([`super::cover_signal_handlers`]).
    fn start_with(two: bool) -> Self {
        super::cover_signal_handlers();
        let mut out = vec![0u8; TEXT_BUFFER];
        let mut err = vec![0u8; TEXT_BUFFER];
        // SAFETY: the address ends with a NUL byte. Both buffers are
        // writable and carry their true length.
        let rc = unsafe {
            TailcatTestRelayStart(
                c"127.0.0.1".as_ptr(),
                out.as_mut_ptr().cast(),
                TEXT_BUFFER as c_int,
                err.as_mut_ptr().cast(),
                TEXT_BUFFER as c_int,
            )
        };
        assert_eq!(rc, 0, "the test relay must start: {}", text_of(&err));
        let region = text_of(&out);
        let value: serde_json::Value = serde_json::from_str(&region).expect("the region is JSON");
        let port = value["Nodes"][0]["DERPPort"]
            .as_i64()
            .and_then(|port| c_int::try_from(port).ok())
            .expect("the region names the relay port");
        let down = Arc::new(AtomicBool::new(false));
        let fetches = Arc::new(AtomicUsize::new(0));
        let mut regions = vec![value.clone()];
        if two {
            let mut other = value.clone();
            let id = value["RegionID"].as_i64().unwrap_or_default() + 1;
            other["RegionID"] = serde_json::json!(id);
            other["RegionCode"] = serde_json::json!("other");
            other["Nodes"][0]["RegionID"] = serde_json::json!(id);
            other["Nodes"][0]["Name"] = serde_json::json!("other");
            other["Nodes"][0]["HostName"] = serde_json::json!("relay-b.example.com");
            regions.push(other);
        }
        let map_url = serve_relay_map(&regions, Arc::clone(&down), Arc::clone(&fetches));
        Self {
            region,
            port,
            map_url,
            down,
            fetches,
        }
    }

    /// The JSON text of the relay region.
    pub fn region(&self) -> &str {
        &self.region
    }

    /// The TCP port of the relay server on the loopback address.
    pub fn relay_port(&self) -> u16 {
        u16::try_from(self.port).expect("the relay port is a TCP port")
    }

    /// The address of the relay map.
    pub fn map_url(&self) -> &str {
        &self.map_url
    }

    /// A Service of the test build that uses this relay server.
    ///
    /// The Service reads the relay map of this fixture for the source
    /// `public`. It reads the region of this fixture for a relay server
    /// of the user. It stays away from the discovery daemon, so it
    /// advertises nothing.
    pub fn service(&self, data_dir: &Path) -> ServiceProcessBuilder {
        ServiceProcess::builder(data_dir)
            .without_local_discovery()
            .env(RELAY_VAR, &self.region)
            .env(MAP_URL_VAR, &self.map_url)
    }

    /// The count of the requests that reached the address of the relay
    /// map, also while the map was down.
    pub fn map_fetches(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }

    /// Take the relay map down, or bring it back. The relay server stays
    /// as it is.
    pub fn set_map_down(&self, down: bool) {
        self.down.store(down, Ordering::SeqCst);
    }

    /// Take the relay server down, or bring it back. The relay map stays
    /// as it is.
    ///
    /// While the relay server is down, it takes each TCP connection and
    /// closes it at once. A relay check then fails, and the cause check
    /// of the node reads `relay_refused`.
    pub fn set_relay_down(&self, down: bool) {
        // SAFETY: the call takes two numbers and keeps nothing.
        let rc = unsafe { TailcatTestRelaySetDown(self.port, c_int::from(down)) };
        assert_eq!(rc, 0, "the test relay must change its mode");
    }

    /// Stop the relay server. The relay map stays as it is.
    ///
    /// The stop closes the port of the relay server and each open
    /// connection. A new connection then gets no answer, and the cause
    /// check of a node reads `relay_unreachable`.
    pub fn stop_relay(&self) {
        // SAFETY: the call takes one number and keeps nothing.
        let rc = unsafe { TailcatTestRelayStop(self.port) };
        assert_eq!(rc, 0, "the test relay must stop");
    }

    /// Start the stopped relay server again, on the same port and with
    /// the same certificate.
    pub fn start_relay(&self) {
        let mut err = vec![0u8; TEXT_BUFFER];
        // SAFETY: the buffer is writable and carries its true length.
        let rc = unsafe {
            TailcatTestRelayRestart(self.port, err.as_mut_ptr().cast(), TEXT_BUFFER as c_int)
        };
        assert_eq!(rc, 0, "the test relay must start again: {}", text_of(&err));
    }

    /// Take the relay server and its relay map down.
    ///
    /// The relay server refuses each new connection. The map server
    /// closes each connection with no answer, so the fetch of the map
    /// fails.
    pub fn stop(&self) {
        self.down.store(true, Ordering::SeqCst);
        // SAFETY: the call takes two numbers and keeps nothing.
        let rc = unsafe { TailcatTestRelaySetDown(self.port, 1) };
        assert_eq!(rc, 0, "the test relay must go down");
    }
}

/// Serve the relay map of the regions `regions` on the loopback address.
/// Give its address.
///
/// The thread answers each request with the map. While `down` is set, it
/// closes each connection with no answer. Each connection adds one to
/// `fetches`. The listener lives until the end of the test process.
fn serve_relay_map(
    regions: &[serde_json::Value],
    down: Arc<AtomicBool>,
    fetches: Arc<AtomicUsize>,
) -> String {
    let map: serde_json::Map<String, serde_json::Value> = regions
        .iter()
        .map(|region| (region["RegionID"].to_string(), region.clone()))
        .collect();
    let body = serde_json::json!({ "Regions": map }).to_string();
    let socket = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port must bind");
    let port = socket
        .local_addr()
        .expect("the socket has an address")
        .port();
    std::thread::spawn(move || {
        for stream in socket.incoming() {
            let Ok(mut stream) = stream else { return };
            fetches.fetch_add(1, Ordering::SeqCst);
            if down.load(Ordering::SeqCst) {
                continue;
            }
            let Ok(copy) = stream.try_clone() else {
                continue;
            };
            let mut reader = BufReader::new(copy);
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 0) && line != "\r\n" {
                line.clear();
            }
            let answer = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(answer.as_bytes());
        }
    });
    format!("http://127.0.0.1:{port}/derpmap.json")
}

/// Whether `text` is a tunnel address of the prefix `fd7a:115c:a1e0::/48`.
pub fn is_tunnel_address(text: &str) -> bool {
    text.parse::<std::net::Ipv6Addr>()
        .is_ok_and(|addr| addr.segments()[..3] == TUNNEL_PREFIX)
}

/// The values of each `name` field of a JSON value. The answer of
/// `network peers --json` holds one such field for each peer of a node.
pub fn peer_names(value: &serde_json::Value) -> Vec<String> {
    match value {
        serde_json::Value::Object(map) => map
            .iter()
            .flat_map(|(key, value)| match (key.as_str(), value) {
                ("name", serde_json::Value::String(name)) => vec![name.clone()],
                _ => peer_names(value),
            })
            .collect(),
        serde_json::Value::Array(items) => items.iter().flat_map(peer_names).collect(),
        _ => Vec::new(),
    }
}
