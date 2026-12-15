#![allow(missing_docs)]
#![cfg(all(feature = "net-tailcat", unix))]
//! The program `tailcat_test_relay`: the test relay server for a live run.
//!
//! The program is an example of this crate. It builds only with the
//! test hooks, as the tests of this crate turn them on. Each test runs
//! the built program as its own process. It reads the one line of the
//! region on stdout, and it reaches both ports on the address of the
//! line. No test reaches a public relay server.

use std::io::{BufRead, BufReader, Read};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The bound of the start of the program, up to its line.
const START_BOUND: Duration = Duration::from_secs(30);

/// The bound of the stop after TERM.
const STOP_BOUND: Duration = Duration::from_secs(5);

/// The bound of one connection and of one STUN answer.
const NET_BOUND: Duration = Duration::from_secs(5);

/// One STUN binding request in the form of the Tailscale library.
///
/// It holds the transaction ID 1 to 12, the software attribute
/// `tailnode`, and the fingerprint of the bytes before it. The STUN
/// server of the test relay answers only such a request.
const STUN_REQUEST: [u8; 40] = [
    0x00, 0x01, 0x00, 0x14, 0x21, 0x12, 0xa4, 0x42, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x80, 0x22, 0x00, 0x08, 0x74, 0x61, 0x69, 0x6c, 0x6e, 0x6f, 0x64, 0x65,
    0x80, 0x28, 0x00, 0x04, 0xb3, 0x2c, 0x37, 0x0f,
];

/// The built program. It is in the `examples` folder beside the folder
/// of this test binary.
fn program() -> PathBuf {
    let exe = std::env::current_exe().expect("the path of the test binary");
    let path = exe
        .parent()
        .and_then(|deps| deps.parent())
        .map(|profile| profile.join("examples").join("tailcat_test_relay"))
        .expect("the build folder of the test binary");
    assert!(
        path.is_file(),
        "the test needs the built program at {}",
        path.display()
    );
    path
}

/// Run the program with `args` to its end. Give its output.
fn run_to_end(args: &[&str]) -> Output {
    Command::new(program())
        .args(args)
        .output()
        .expect("the program must start")
}

/// The lines of a text.
fn lines_of(bytes: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(str::to_string)
        .collect()
}

/// One address of this host that is not a loopback address.
///
/// A UDP socket that connects to a documentation address gives the
/// source address of its route. The connect sends no datagram. With no
/// such route, the test uses 127.0.0.2.
fn other_address() -> Ipv4Addr {
    let routed = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .and_then(|socket| {
            socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9))?;
            socket.local_addr()
        })
        .ok()
        .and_then(|addr| match addr {
            SocketAddr::V4(v4) if !v4.ip().is_loopback() && !v4.ip().is_unspecified() => {
                Some(*v4.ip())
            }
            _ => None,
        });
    routed.unwrap_or_else(|| {
        eprintln!(
            "this host has no address that is not a loopback address: the test uses 127.0.0.2"
        );
        Ipv4Addr::new(127, 0, 0, 2)
    })
}

/// A running program, its stdout lines, and its stderr text.
struct Running {
    child: Child,
    stdout: mpsc::Receiver<String>,
    stderr: Option<std::thread::JoinHandle<String>>,
}

impl Running {
    /// Start the program on `addr`.
    fn start(addr: Ipv4Addr) -> Self {
        let mut child = Command::new(program())
            .args(["--listen", &addr.to_string()])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the program must start");
        let out = child.stdout.take().expect("the stdout pipe");
        let mut err = child.stderr.take().expect("the stderr pipe");
        let (tx, stdout) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines() {
                let Ok(line) = line else { return };
                if tx.send(line).is_err() {
                    return;
                }
            }
        });
        let stderr = std::thread::spawn(move || {
            let mut text = String::new();
            let _ = err.read_to_string(&mut text);
            text
        });
        Self {
            child,
            stdout,
            stderr: Some(stderr),
        }
    }

    /// Send TERM, and wait for the end inside [`STOP_BOUND`]. Give the
    /// exit code, the time of the stop, the stdout lines after the
    /// first one, and the stderr text.
    fn terminate(mut self) -> (Option<i32>, Duration, Vec<String>, String) {
        let pid = libc::pid_t::try_from(self.child.id()).expect("the PID of the program");
        // SAFETY: the PID names the child of this test, and the child
        // runs until the wait below collects it.
        let rc = unsafe { libc::kill(pid, libc::SIGTERM) };
        assert_eq!(rc, 0, "TERM must reach the program");
        let sent = Instant::now();
        let code = loop {
            if let Some(status) = self.child.try_wait().expect("the wait of the program") {
                break status.code();
            }
            if sent.elapsed() > STOP_BOUND {
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!("the program did not stop within {STOP_BOUND:?} after TERM");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let took = sent.elapsed();
        let rest: Vec<String> = self.stdout.iter().collect();
        let stderr = self
            .stderr
            .take()
            .and_then(|reader| reader.join().ok())
            .unwrap_or_default();
        (code, took, rest, stderr)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Whether the STUN server on `addr` answers the request of
/// [`STUN_REQUEST`] with a success answer of the same transaction.
fn stun_answers(addr: SocketAddr) -> bool {
    let Ok(socket) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else {
        return false;
    };
    if socket.set_read_timeout(Some(NET_BOUND)).is_err()
        || socket.send_to(&STUN_REQUEST, addr).is_err()
    {
        return false;
    }
    let mut answer = [0u8; 512];
    match socket.recv_from(&mut answer) {
        Ok((n, from)) => {
            from == addr
                && n >= 20
                && answer[..2] == [0x01, 0x01]
                && answer[8..20] == STUN_REQUEST[8..20]
        }
        Err(_) => false,
    }
}

/// Run the program on `addr`, and check the line, both ports, and the
/// stop after TERM.
fn check_program_on(addr: Ipv4Addr) {
    let running = Running::start(addr);
    let line = running
        .stdout
        .recv_timeout(START_BOUND)
        .unwrap_or_else(|_| panic!("the program on {addr} wrote no line"));
    let region: serde_json::Value = serde_json::from_str(&line)
        .unwrap_or_else(|e| panic!("the first stdout line is the region text: {e}: {line}"));
    let node = &region["Nodes"][0];
    assert_eq!(node["HostName"], addr.to_string(), "the host name: {line}");
    assert_eq!(node["IPv4"], addr.to_string(), "the IPv4 address: {line}");
    assert_eq!(region["RegionID"], 900, "the region number: {line}");
    assert!(
        node["CertName"]
            .as_str()
            .is_some_and(|pin| pin.starts_with("sha256-raw:")),
        "the certificate pin: {line}"
    );
    let port = |name: &str| {
        node[name]
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port != 0)
            .unwrap_or_else(|| panic!("the region names the {name}: {line}"))
    };
    let relay = SocketAddr::from((addr, port("DERPPort")));
    let stun = SocketAddr::from((addr, port("STUNPort")));

    assert!(
        TcpStream::connect_timeout(&relay, NET_BOUND).is_ok(),
        "the relay port on {relay} takes a connection"
    );
    assert!(stun_answers(stun), "the STUN port on {stun} answers");

    let (code, took, rest, stderr) = running.terminate();
    assert_eq!(code, Some(0), "the exit after TERM; stderr: {stderr}");
    assert!(took <= STOP_BOUND, "the stop took {took:?}");
    assert!(rest.is_empty(), "stdout holds exactly one line: {rest:?}");
    assert!(
        TcpStream::connect_timeout(&relay, NET_BOUND).is_err(),
        "the relay port on {relay} is closed after the stop"
    );
}

/// The program serves the test relay on the loopback address and on
/// one other address of this host. Each run writes one region line that
/// names its address. Both ports answer on that address. TERM ends the
/// program with exit 0 within 5 s.
///
/// Falsification: let the hook bind 127.0.0.1 whatever its input is.
/// The connection to the other address then fails, and the test goes
/// RED. Let the region name 127.0.0.1 whatever the input is. The host
/// name check of the second run goes RED. Let the program write a log
/// line on stdout before the region. The parse of the first line goes
/// RED.
#[test]
fn lan_tailcat_the_relay_program_serves_on_the_given_address() {
    check_program_on(Ipv4Addr::LOCALHOST);
    check_program_on(other_address());
}

/// A missing or bad address is a usage error: exit 2, one line on
/// stderr, and no line on stdout.
#[test]
fn the_relay_program_refuses_a_missing_or_bad_address() {
    let cases: [&[&str]; 7] = [
        &[],
        &["--listen"],
        &["--listen", "not-an-address"],
        &["--listen", "0.0.0.0"],
        &["--listen", "::1"],
        &["--listen", "127.0.0.1", "extra"],
        &["--port", "127.0.0.1"],
    ];
    for args in cases {
        let output = run_to_end(args);
        let stderr = lines_of(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {stderr:?}");
        assert_eq!(stderr.len(), 1, "{args:?}: one stderr line: {stderr:?}");
        assert!(output.stdout.is_empty(), "{args:?}: no stdout");
    }
}

/// A start that fails exits 1 with one line on stderr and no line on
/// stdout. The documentation address 192.0.2.1 is no address of this
/// host, so the bind fails.
#[test]
fn lan_tailcat_the_relay_program_exits_1_when_the_start_fails() {
    let output = run_to_end(&["--listen", "192.0.2.1"]);
    let stderr = lines_of(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr:?}");
    assert_eq!(stderr.len(), 1, "one stderr line: {stderr:?}");
    assert!(output.stdout.is_empty(), "no stdout");
}
