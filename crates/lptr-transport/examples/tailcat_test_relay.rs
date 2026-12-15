//! The test relay server of the Tailcat tunnel, for a live run on hosts.
//!
//! Test use only. The program builds only with the test hooks of this
//! crate, as its tests turn them on. A plain build holds no part of it.
//!
//! Usage: `tailcat_test_relay --listen <IPv4 address>`.
//!
//! The program starts the test relay server and its STUN server on the
//! address. It writes one line to stdout: the region text in the form
//! of the test variable `LPTR_TEST_TAILCAT_RELAY`. The region names the
//! address as the host name and as the IPv4 address of the node. Log
//! lines go to stderr. TERM or INT stops the server, and the program
//! exits 0.
//!
//! Exit codes: 0 after TERM or INT, 1 for a failed start, and 2 for a
//! missing or bad address.

use std::ffi::{CStr, CString, OsString};
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::raw::{c_char, c_int};
use std::process::ExitCode;

use tokio::signal::unix::{SignalKind, signal};

// The exports below live in the Go archive of this crate. The crate
// links that archive only into a program that uses the crate.
extern crate lptr_transport;

// SAFETY: these functions are exports of the overlay file
// `go/looptier_tailcat_testhooks.go` of this crate. Each one takes C
// strings that end with a NUL byte, and buffers with their length. It
// writes at most that length into a buffer. The program builds only
// with the test hooks, so the archive holds each export.
unsafe extern "C" {
    fn TailcatTestRelayStart(
        listen: *const c_char,
        region_out: *mut c_char,
        region_len: c_int,
        err_out: *mut c_char,
        err_len: c_int,
    ) -> c_int;
    fn TailcatTestRelayStop(port: c_int) -> c_int;
}

/// The size of each text buffer of a call.
const TEXT_BUFFER: usize = 4096;

/// The usage line of a missing or bad address.
const USAGE: &str = "usage: tailcat_test_relay --listen <IPv4 address>";

/// The exit code of a usage error.
const EXIT_USAGE: u8 = 2;

/// The exit code of a failed start.
const EXIT_FAILED: u8 = 1;

/// The text of a NUL-terminated buffer.
fn text_of(buf: &[u8]) -> String {
    CStr::from_bytes_until_nul(buf)
        .map(|text| text.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The listen address of the arguments, or `None` for a missing or bad
/// value. The address must be one dotted IPv4 address of a host. An
/// argument that is not valid text is a bad value.
fn listen_address(args: &[OsString]) -> Option<Ipv4Addr> {
    match args {
        [flag, value] if flag == "--listen" => value
            .to_str()?
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|addr| !addr.is_unspecified()),
        _ => None,
    }
}

/// Start the test relay server on `addr`. Give the region text and the
/// relay port.
fn start(addr: Ipv4Addr) -> Result<(String, c_int), String> {
    let listen = CString::new(addr.to_string()).map_err(|e| e.to_string())?;
    let mut out = vec![0u8; TEXT_BUFFER];
    let mut err = vec![0u8; TEXT_BUFFER];
    // SAFETY: the address ends with a NUL byte. Both buffers are
    // writable and carry their true length.
    let rc = unsafe {
        TailcatTestRelayStart(
            listen.as_ptr(),
            out.as_mut_ptr().cast(),
            TEXT_BUFFER as c_int,
            err.as_mut_ptr().cast(),
            TEXT_BUFFER as c_int,
        )
    };
    if rc != 0 {
        return Err(format!(
            "the test relay did not start on {addr}: code {rc}: {}",
            text_of(&err)
        ));
    }
    let region = text_of(&out);
    let port = serde_json::from_str::<serde_json::Value>(&region)
        .ok()
        .and_then(|value| value["Nodes"][0]["DERPPort"].as_i64())
        .and_then(|port| c_int::try_from(port).ok())
        .ok_or_else(|| "the region names no relay port".to_string())?;
    Ok((region, port))
}

/// Serve the test relay on `addr` until TERM or INT.
fn run(addr: Ipv4Addr) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("the runtime did not start: {e}"))?;
    runtime.block_on(async {
        // The handlers come first, so a TERM right after the line stops
        // the server.
        let mut term = signal(SignalKind::terminate())
            .map_err(|e| format!("the TERM handler did not start: {e}"))?;
        let mut int = signal(SignalKind::interrupt())
            .map_err(|e| format!("the INT handler did not start: {e}"))?;
        let (region, port) = start(addr)?;
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "{region}")
            .and_then(|()| stdout.flush())
            .map_err(|e| format!("the region line did not reach stdout: {e}"))?;
        drop(stdout);
        eprintln!("tailcat_test_relay: the test relay serves on {addr}, relay port {port}");
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
        // SAFETY: the call takes one number and keeps nothing.
        let rc = unsafe { TailcatTestRelayStop(port) };
        eprintln!("tailcat_test_relay: stopped (code {rc})");
        Ok(())
    })
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let Some(addr) = listen_address(&args) else {
        eprintln!("{USAGE}");
        return ExitCode::from(EXIT_USAGE);
    };
    match run(addr) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tailcat_test_relay: {e}");
            ExitCode::from(EXIT_FAILED)
        }
    }
}
