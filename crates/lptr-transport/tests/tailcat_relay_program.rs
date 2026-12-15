#![allow(missing_docs)]
#![cfg(all(feature = "net-tailcat", unix))]
//! The program `tailcat_test_relay`: the test relay server for a live run.
//!
//! The program is an example of this crate. It builds only with the
//! test hooks, as the tests of this crate turn them on. Each test runs
//! the built program as its own process. It reads the one line of the
//! region on stdout, and it reaches both ports on the address of the
//! line. No test reaches a public relay server.

use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Read};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use lptr_transport::tailcat::{TailcatConfig, TailcatNode, TailcatRelay, new_keys};

/// The bound of the start of the program, up to its line.
const START_BOUND: Duration = Duration::from_secs(30);

/// The bound of a run of the program that ends by itself.
const END_BOUND: Duration = Duration::from_secs(30);

/// The bound of the stop after TERM.
const STOP_BOUND: Duration = Duration::from_secs(5);

/// The bound of the reap after the guard kills the program.
const REAP_BOUND: Duration = Duration::from_secs(5);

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

/// Run the program with `args` to its end, inside [`END_BOUND`].
fn run_to_end<S: AsRef<OsStr>>(args: &[S]) -> Ended {
    Running::spawn(args).wait_end(END_BOUND, "a run that ends by itself")
}

/// One message of the reader of a pipe.
#[derive(Debug)]
enum Piped {
    /// One line of text.
    Line(String),
    /// A read error, or a line that is not valid text. The reader stops.
    Failed(std::io::Error),
    /// The normal end of the pipe.
    End,
}

/// Start a thread that sends each line of `pipe` to `tx`. The thread
/// sends [`Piped::End`] at the end of the pipe, or [`Piped::Failed`] at
/// the first read error.
fn read_lines(pipe: impl Read + Send + 'static, tx: mpsc::Sender<Piped>) {
    std::thread::spawn(move || {
        for line in BufReader::new(pipe).lines() {
            let message = match line {
                Ok(line) => Piped::Line(line),
                Err(e) => Piped::Failed(e),
            };
            let failed = matches!(message, Piped::Failed(_));
            if tx.send(message).is_err() || failed {
                return;
            }
        }
        let _ = tx.send(Piped::End);
    });
}

/// Take each line of `lines` up to the end of its pipe. The pipe ends
/// inside `bound`, or the call panics. A read error, a line that is not
/// valid text, or a reader that stops with no end also panics.
fn drain(lines: &mpsc::Receiver<Piped>, bound: Duration) -> Vec<String> {
    let deadline = Instant::now() + bound;
    let mut taken = Vec::new();
    loop {
        match lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(Piped::Line(line)) => taken.push(line),
            Ok(Piped::End) => return taken,
            Ok(Piped::Failed(e)) => {
                panic!("a pipe of the program failed after {taken:?}: {e}")
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                panic!("the reader of a pipe stopped with no end after {taken:?}")
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!("a pipe of the program did not end within {bound:?}")
            }
        }
    }
}

/// Wait for the end of `child` inside `bound`. Give `None` at the bound.
fn reap_within(child: &mut Child, bound: Duration) -> std::io::Result<Option<ExitStatus>> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if start.elapsed() > bound {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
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

/// The end of a run. It holds the exit code and the stderr lines. It
/// also holds the stdout lines that the test did not take before.
struct Ended {
    code: Option<i32>,
    stdout: Vec<String>,
    stderr: Vec<String>,
}

/// A running program and the lines of its two pipes.
///
/// The value is the guard of the program. Its drop kills and reaps a
/// program that still runs: after a bound, a failed assertion, or a
/// panic. So no test leaves a relay process.
struct Running {
    child: Child,
    stdout: mpsc::Receiver<Piped>,
    stderr: mpsc::Receiver<Piped>,
}

impl Running {
    /// Start the program with `args`.
    ///
    /// The guard owns the child right after the spawn. Each later step
    /// that can panic, such as the start of a reader thread, comes after.
    /// So the drop of the guard kills and reaps the child at such a panic.
    fn spawn<S: AsRef<OsStr>>(args: &[S]) -> Self {
        let (out_tx, stdout) = mpsc::channel();
        let (err_tx, stderr) = mpsc::channel();
        let child = Command::new(program())
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the program must start");
        let mut running = Self {
            child,
            stdout,
            stderr,
        };
        let out = running.child.stdout.take().expect("the stdout pipe");
        let err = running.child.stderr.take().expect("the stderr pipe");
        read_lines(out, out_tx);
        read_lines(err, err_tx);
        running
    }

    /// Start the program on `addr`.
    fn start(addr: Ipv4Addr) -> Self {
        Self::spawn(&["--listen", &addr.to_string()])
    }

    /// Wait for the end of the program inside `bound`, and take the
    /// lines of both pipes. At the bound, the call panics, and the drop
    /// kills and reaps the program.
    fn wait_end(mut self, bound: Duration, what: &str) -> Ended {
        let status = reap_within(&mut self.child, bound)
            .expect("the wait of the program")
            .unwrap_or_else(|| panic!("the program did not end within {bound:?}: {what}"));
        Ended {
            code: status.code(),
            stdout: drain(&self.stdout, bound),
            stderr: drain(&self.stderr, bound),
        }
    }

    /// Send TERM, and wait for the end inside [`STOP_BOUND`]. Give the
    /// end and the time of the stop.
    fn terminate(self) -> (Ended, Duration) {
        let pid = libc::pid_t::try_from(self.child.id()).expect("the PID of the program");
        // SAFETY: the PID names the child of this test. Only `wait_end`
        // and the drop reap the child, and both come after this call. So
        // the PID names no other process, also when the child has ended.
        let rc = unsafe { libc::kill(pid, libc::SIGTERM) };
        assert_eq!(rc, 0, "TERM must reach the program");
        let sent = Instant::now();
        let ended = self.wait_end(STOP_BOUND, "the stop after TERM");
        (ended, sent.elapsed())
    }
}

impl Drop for Running {
    /// Kill and reap a program that still runs. A step that fails writes
    /// the PID to stderr, and the drop does not block past
    /// [`REAP_BOUND`]. The drop does not panic, because it can run inside
    /// a panic.
    fn drop(&mut self) {
        let pid = self.child.id();
        match self.child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {}
            Err(e) => {
                eprintln!("the guard cannot read the state of the program {pid}: {e}");
                return;
            }
        }
        if let Err(e) = self.child.kill() {
            eprintln!("the guard cannot kill the program {pid}: {e}");
            return;
        }
        match reap_within(&mut self.child, REAP_BOUND) {
            Ok(Some(_)) => {}
            Ok(None) => eprintln!("the guard did not reap the program {pid} within {REAP_BOUND:?}"),
            Err(e) => eprintln!("the guard cannot reap the program {pid}: {e}"),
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

/// Start a node on the region `line`, and run its relay check.
///
/// The check client of the node dials the server of the node through
/// the relay of the region. The relay client trusts the relay server
/// only by the certificate pin of the region. So the check passes only
/// when the pin of the line is the pin of the running server.
fn check_relay_on(line: &str) {
    let (node_key, psk) = new_keys().expect("the keys of the node");
    let (check_key, _) = new_keys().expect("the check key");
    let config = TailcatConfig {
        node_key,
        psk,
        check_key,
        relay: TailcatRelay::Region(line.to_owned()),
    };
    let node = TailcatNode::start(&config)
        .unwrap_or_else(|e| panic!("a node on the region must start: {e}: {line}"));
    if let Err(e) = node.check_relay() {
        panic!("the relay check through the region must pass: {e}: {line}");
    }
}

/// Run the program on `addr`. Check the line, both ports, and the relay
/// check through the line. Then check the stop after TERM.
fn check_program_on(addr: Ipv4Addr) {
    let running = Running::start(addr);
    let line = match running.stdout.recv_timeout(START_BOUND) {
        Ok(Piped::Line(line)) => line,
        other => panic!("the program on {addr} wrote no line: {other:?}"),
    };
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
    check_relay_on(&line);

    let (ended, took) = running.terminate();
    assert_eq!(
        ended.code,
        Some(0),
        "the exit after TERM: {:?}",
        ended.stderr
    );
    assert!(took <= STOP_BOUND, "the stop took {took:?}");
    let rest = ended.stdout;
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
/// RED. Let the hook write a zero hash as the pin. The relay check goes
/// RED.
#[test]
fn lan_tailcat_the_relay_program_serves_on_the_given_address() {
    check_program_on(Ipv4Addr::LOCALHOST);
    check_program_on(other_address());
}

/// A missing or bad address is a usage error: exit 2, one line on
/// stderr, and no line on stdout. An argument that is not valid text is
/// a bad address too. Each run ends inside its bound, or the guard
/// kills it.
///
/// Falsification: let the program start a relay for a missing address.
/// The first run then waits for a signal, and the test goes RED at its
/// bound. Let the program read its arguments as text. The run with the
/// byte 0xff then panics, and the exit code check goes RED. Let the
/// program write the byte 0xff and a new line to stdout before its usage
/// exit. The reader then sends a read error, and the drain goes RED.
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
    let not_text = [OsStr::new("--listen"), OsStr::from_bytes(b"127.0.0.\xff")];
    let runs = cases
        .into_iter()
        .map(|args| (format!("{args:?}"), run_to_end(args)))
        .chain([(format!("{not_text:?}"), run_to_end(&not_text))]);
    for (args, ended) in runs {
        let stderr = ended.stderr;
        assert_eq!(ended.code, Some(2), "{args}: {stderr:?}");
        assert_eq!(stderr.len(), 1, "{args}: one stderr line: {stderr:?}");
        assert!(ended.stdout.is_empty(), "{args}: no stdout");
    }
}

/// A start that fails exits 1 with one line on stderr and no line on
/// stdout. The documentation address 192.0.2.1 is no address of this
/// host, so the bind fails.
#[test]
fn lan_tailcat_the_relay_program_exits_1_when_the_start_fails() {
    let ended = run_to_end(&["--listen", "192.0.2.1"]);
    let stderr = ended.stderr;
    assert_eq!(ended.code, Some(1), "{stderr:?}");
    assert_eq!(stderr.len(), 1, "one stderr line: {stderr:?}");
    assert!(ended.stdout.is_empty(), "no stdout");
}
