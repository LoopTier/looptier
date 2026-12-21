//! A driver for the two-service link flow over the command line.
//!
//! One side runs the dialer command: `lptr control request` asks for
//! control of the peer, and `lptr grant add` offers control of the
//! dialer. The other side runs `lptr grant requests` and then `lptr
//! grant allow`.
//!
//! The end that writes the grant shows the three cards and takes the
//! pick. The other end shows the three symbols. A control request
//! therefore picks at the target, and a grant offer picks at the
//! dialer. The driver reads both screens, picks one card, and returns
//! the output of every command.
//!
//! The driver starts no service. The caller starts both services and gives
//! the driver their data directories.
//!
//! Every command runs under a guard. A failed assertion therefore leaves no
//! `lptr` process behind.

use std::io::Write;
use std::path::Path;
use std::process::{Child, ChildStdin, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How long the driver waits for the inbound request on the target.
const REQUEST_BUDGET: Duration = Duration::from_secs(30);

/// How long the driver waits for the three cards of the target.
const CARD_BUDGET: Duration = Duration::from_secs(20);

/// How long the driver waits for the symbols of the requester.
const TRIPLE_BUDGET: Duration = Duration::from_secs(20);

/// How long a command may take to end after the target sends its pick.
///
/// The two services exchange the result of the pick, and then both
/// commands return. The observed time on the validation host is one poll
/// step of the driver, 50 milliseconds. The bound keeps a wide margin for
/// a loaded host.
const PICK_BOUND: Duration = Duration::from_secs(20);

/// How long the requester may take to end when the target sends no pick.
///
/// The verification window of the target is 30 seconds. The target ends
/// the window, answers the requester, and the requester returns. The bound
/// adds 15 seconds of margin to the window.
const NO_PICK_BOUND: Duration = Duration::from_secs(45);

/// What the person does when the three cards appear.
#[derive(Clone, Copy, Debug)]
#[allow(dead_code)]
pub enum Pick {
    /// Pick the card that carries the symbols of the other end.
    True,
    /// Pick a card that carries other symbols.
    Wrong,
    /// Send no pick, and hold the command open past the window.
    None,
    /// End the command at the card prompt.
    ///
    /// The driver kills the command that shows the cards. Its connection
    /// to the Service then ends while the pick is open.
    Vanish,
}

/// The end of one command of the flow.
#[allow(dead_code)]
pub struct CommandEnd {
    /// The exit status, or `None` when the driver had to end the command.
    pub status: Option<ExitStatus>,
    /// How long the driver waited for the command to end by itself.
    ///
    /// The value is zero when the driver waited for no end at all.
    pub bound: Duration,
    /// Every line that the command wrote on stdout.
    pub stdout: Vec<String>,
    /// Every line that the command wrote on stderr.
    pub stderr: Vec<String>,
    /// Every raw byte that the command wrote on stdout.
    pub stdout_bytes: Vec<u8>,
    /// Every raw byte that the command wrote on stderr.
    pub stderr_bytes: Vec<u8>,
}

#[allow(dead_code)]
impl CommandEnd {
    /// Report whether the command ended with success.
    pub fn success(&self) -> bool {
        matches!(self.status, Some(status) if status.success())
    }

    /// Report whether the command ended by itself with a failure status.
    ///
    /// A command that the driver had to end returns false here. Its status
    /// is `None`, so a case that expects an abort of the service fails on
    /// it. Use [`CommandEnd::end_text`] in the assertion message: it names
    /// the bound that the command overran.
    pub fn exited_with_failure(&self) -> bool {
        matches!(self.status, Some(status) if !status.success())
    }

    /// Describe how the command ended, for an assertion message.
    ///
    /// The text names the exit status, or the bound that the command
    /// overran.
    pub fn end_text(&self) -> String {
        match self.status {
            Some(status) => format!("the command exited with {status}"),
            None if self.bound.is_zero() => "the driver ended the command".to_string(),
            None => format!("the command still ran after {:?}", self.bound),
        }
    }

    /// Return the whole stdout as one text.
    pub fn stdout_text(&self) -> String {
        self.stdout.join("\n")
    }

    /// Return the whole stderr as one text.
    pub fn stderr_text(&self) -> String {
        self.stderr.join("\n")
    }
}

/// The result of one driven link.
#[allow(dead_code)]
pub struct LinkRun {
    /// The end of the dialer command.
    pub request: CommandEnd,
    /// The end of `lptr grant allow` on the target.
    pub allow: CommandEnd,
    /// The symbol line of the flow.
    pub triple: String,
    /// The peer line that the dialer showed before its symbols.
    ///
    /// An overlay link learns the peer identity from the key of the
    /// handshake, and the command names it here. A local link already
    /// knows the identity and prints no such line.
    pub peer_line: String,
    /// The three card lines of the flow.
    pub cards: Vec<String>,
    /// The number of the card that carries the requester symbols.
    ///
    /// The value counts from one, as the command prints it.
    pub true_pick: usize,
    /// How many of the three cards carry the requester symbols.
    pub matching_cards: usize,
    /// The request identifier that `grant requests` showed.
    pub request_id: String,
    /// The stdout of the `grant requests` call that found the request.
    pub requests_view: String,
    /// The raw output of every `grant requests` call of the poll.
    ///
    /// Each entry names one stream of one call and holds its bytes. A
    /// leak scan reads them. A lossy text of the last call alone can drop
    /// a raw byte. It can also drop a whole earlier call.
    pub request_polls: Vec<(String, Vec<u8>)>,
    /// When the driver killed the command at the card prompt.
    ///
    /// The value is `None` unless the pick was [`Pick::Vanish`].
    pub vanished_at: Option<Instant>,
}

/// Which command the dialer runs.
#[derive(Clone, Copy, Debug)]
#[allow(dead_code)]
pub enum DialerCommand {
    /// `control request`: the dialer asks for control of the peer.
    ControlRequest,
    /// `grant add`: the dialer offers control of itself.
    GrantAdd,
}

/// Drive one link from the requester to the target.
///
/// `peer` names the target for `control request`. `network` holds the profile
/// name of an overlay link, or `None` for the local path. `pick` selects
/// what the target answers.
#[allow(dead_code)]
pub fn drive_link(
    requester: &Path,
    target: &Path,
    peer: &str,
    network: Option<&str>,
    pick: Pick,
) -> LinkRun {
    drive_flow(
        requester,
        target,
        peer,
        network,
        pick,
        DialerCommand::ControlRequest,
    )
}

/// Drive one `grant add` from the dialer to the peer.
///
/// The dialer offers control of itself. The person at the peer reads the
/// offer in the request list and picks a card.
#[allow(dead_code)]
pub fn drive_grant_add(dialer: &Path, peer_dir: &Path, peer: &str, pick: Pick) -> LinkRun {
    drive_flow(dialer, peer_dir, peer, None, pick, DialerCommand::GrantAdd)
}

/// Drive one `grant add --network` from the dialer to the peer.
///
/// `peer` names the overlay candidate: an address or a host name of the
/// peer list. `network` names the profile that carries it.
#[allow(dead_code)]
pub fn drive_grant_add_network(
    dialer: &Path,
    peer_dir: &Path,
    peer: &str,
    network: &str,
    pick: Pick,
) -> LinkRun {
    drive_flow(
        dialer,
        peer_dir,
        peer,
        Some(network),
        pick,
        DialerCommand::GrantAdd,
    )
}

/// Drive one flow of either dialer command.
#[allow(dead_code)]
fn drive_flow(
    requester: &Path,
    target: &Path,
    peer: &str,
    network: Option<&str>,
    pick: Pick,
    command: DialerCommand,
) -> LinkRun {
    let mut request = spawn_dialer(requester, peer, network, command);
    let poll = wait_for_request(target, REQUEST_BUDGET);
    let (request_id, requests_view) = match poll.found {
        Some(found) => found,
        None => panic!(
            "the target must show the inbound request inside {REQUEST_BUDGET:?}; \
             the dialer wrote stdout={:?} stderr={:?}",
            request.stdout_snapshot(),
            request.stderr_snapshot()
        ),
    };

    let mut allow = spawn_access_allow(target, &request_id);

    // The end that writes the grant shows the cards and picks one. A
    // grant offer writes the grant at the dialer.
    let dialer_picks = matches!(command, DialerCommand::GrantAdd);
    let (cards, peer_line, triple) = if dialer_picks {
        let cards = read_cards(&request, CARD_BUDGET);
        let (peer_line, triple) = read_triple(&allow, TRIPLE_BUDGET);
        (cards, peer_line, triple)
    } else {
        let cards = read_cards(&allow, CARD_BUDGET);
        let (peer_line, triple) = read_triple(&request, TRIPLE_BUDGET);
        (cards, peer_line, triple)
    };
    assert_eq!(
        cards.len(),
        3,
        "the end that validates must show three cards, it showed: {:?} {:?}",
        request.stdout_snapshot(),
        allow.stdout_snapshot()
    );
    assert!(
        !triple.is_empty(),
        "the other end must show the symbols; dialer stdout={:?} stderr={:?}; allow stdout={:?}",
        request.stdout_snapshot(),
        request.stderr_snapshot(),
        allow.stdout_snapshot()
    );

    let body = emoji_body(&triple);
    let matching_cards = cards.iter().filter(|c| emoji_body(c) == body).count();
    let true_pick = cards
        .iter()
        .position(|card| emoji_body(card) == body)
        .map(|index| index + 1)
        .unwrap_or_else(|| {
            panic!(
                "one card must carry the dialer symbols; symbols=[{body}] cards={:?}",
                cards.iter().map(|c| emoji_body(c)).collect::<Vec<_>>()
            )
        });

    let vanished_at = {
        let picker = if dialer_picks {
            &mut request
        } else {
            &mut allow
        };
        match pick {
            Pick::True => picker.write_pick(true_pick),
            Pick::Wrong => picker.write_pick(true_pick % 3 + 1),
            Pick::None => {}
            Pick::Vanish => picker.vanish(),
        }
        matches!(pick, Pick::Vanish).then(Instant::now)
    };

    // Each outcome carries its own bound. A pick ends both commands at
    // once. Without a pick the end that shows the symbols waits out the
    // window.
    //
    // `grant add` shows the cards of a grant offer. Its prompt runs
    // beside the flow, so the end of that flow ends the command. The
    // prompt of `grant allow` holds its read of the standard input, so
    // the driver ends that command.
    let (request_bound, allow_bound) = match (pick, dialer_picks) {
        (Pick::None, true) => (NO_PICK_BOUND, NO_PICK_BOUND),
        (Pick::None, false) => (NO_PICK_BOUND, Duration::ZERO),
        _ => (PICK_BOUND, PICK_BOUND),
    };
    let request_status = request.wait(request_bound);
    let allow_status = match (pick, dialer_picks) {
        (Pick::None, false) => None,
        _ => allow.wait(allow_bound),
    };

    LinkRun {
        request: request.end(request_status, request_bound),
        allow: allow.end(allow_status, allow_bound),
        triple,
        peer_line,
        cards,
        true_pick,
        matching_cards,
        request_id,
        requests_view,
        request_polls: poll.captures,
        vanished_at,
    }
}

/// Return the full Device ID of the service in one data directory.
///
/// The value comes from `lptr point self`, so it is the identifier that the
/// service itself reports.
#[allow(dead_code)]
pub fn self_device_id(data_dir: &Path) -> String {
    let output = super::lptr_cmd(data_dir)
        .env("LC_ALL", "C")
        .args(["point", "self"])
        .timeout(Duration::from_secs(20))
        .output()
        .expect("point self must run");
    assert!(
        output.status.success(),
        "point self must succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .find(|line| line.starts_with("Point ID:"))
        .and_then(|line| line.split_whitespace().last())
        .unwrap_or_else(|| panic!("point self must print the Point ID: {stdout}"))
        .to_string()
}

/// Return the symbol body of a triple line or a card line.
///
/// A triple line is `emoji name   emoji name   emoji name - 30s`. A card
/// line carries the same body behind `N) `. The function returns the body
/// alone, so a triple and a card compare directly.
#[allow(dead_code)]
pub fn emoji_body(line: &str) -> String {
    let text = line.trim();
    // Drop the card number.
    let text = if text.len() > 2 && text.as_bytes()[1] == b')' {
        text[2..].trim_start()
    } else {
        text
    };
    // Drop the remaining seconds of a triple line.
    let text = match text.rfind(" - ") {
        Some(index) => {
            let tail = &text[index + 3..];
            if tail.ends_with('s') && tail[..tail.len() - 1].parse::<u64>().is_ok() {
                &text[..index]
            } else {
                text
            }
        }
        None => text,
    };
    text.trim().to_string()
}

// ---------------------------------------------------------------------------
// One running command
// ---------------------------------------------------------------------------

/// One `lptr` command of the flow, with its output and its guard.
///
/// Two reader threads drain the pipes, so the command never blocks on a full
/// pipe. The drop of the value kills the command and reaps it.
struct RunningCommand {
    /// The command process.
    child: Child,
    /// The live stdout lines.
    lines: mpsc::Receiver<String>,
    /// Every stdout line that arrived.
    stdout: Arc<Mutex<Vec<String>>>,
    /// Every stderr line that arrived.
    stderr: Arc<Mutex<Vec<String>>>,
    /// Every raw stdout byte that arrived.
    stdout_bytes: Arc<Mutex<Vec<u8>>>,
    /// Every raw stderr byte that arrived.
    stderr_bytes: Arc<Mutex<Vec<u8>>>,
    /// The pipe to the standard input of the command.
    stdin: Option<ChildStdin>,
    /// The reader thread of stdout, until the join takes it.
    stdout_reader: Option<JoinHandle<()>>,
    /// The reader thread of stderr, until the join takes it.
    stderr_reader: Option<JoinHandle<()>>,
}

impl RunningCommand {
    /// Take a spawned command with piped streams.
    fn new(mut child: Child) -> Self {
        let out = child.stdout.take().expect("stdout must be piped");
        let err = child.stderr.take().expect("stderr must be piped");
        let stdin = child.stdin.take();

        let stdout = Arc::new(Mutex::new(Vec::new()));
        let stdout_bytes = Arc::new(Mutex::new(Vec::new()));
        let (tx, lines) = mpsc::channel();
        let stdout_reader = super::capture_stream(
            out,
            Arc::clone(&stdout_bytes),
            Arc::clone(&stdout),
            Some(tx),
        );

        let stderr = Arc::new(Mutex::new(Vec::new()));
        let stderr_bytes = Arc::new(Mutex::new(Vec::new()));
        let stderr_reader =
            super::capture_stream(err, Arc::clone(&stderr_bytes), Arc::clone(&stderr), None);

        Self {
            child,
            lines,
            stdout,
            stderr,
            stdout_bytes,
            stderr_bytes,
            stdin,
            stdout_reader: Some(stdout_reader),
            stderr_reader: Some(stderr_reader),
        }
    }

    /// Return the stdout lines that arrived so far.
    fn stdout_snapshot(&self) -> Vec<String> {
        self.stdout
            .lock()
            .unwrap_or_else(|held| held.into_inner())
            .clone()
    }

    /// Return the stderr lines that arrived so far.
    fn stderr_snapshot(&self) -> Vec<String> {
        self.stderr
            .lock()
            .unwrap_or_else(|held| held.into_inner())
            .clone()
    }

    /// Return every raw stdout byte that arrived so far.
    fn stdout_bytes_snapshot(&self) -> Vec<u8> {
        self.stdout_bytes
            .lock()
            .unwrap_or_else(|held| held.into_inner())
            .clone()
    }

    /// Return every raw stderr byte that arrived so far.
    fn stderr_bytes_snapshot(&self) -> Vec<u8> {
        self.stderr_bytes
            .lock()
            .unwrap_or_else(|held| held.into_inner())
            .clone()
    }

    /// Kill the command and reap it.
    ///
    /// The kill ends the process at once, so its connection to the
    /// Service closes with no last message.
    fn vanish(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Write one card number to the standard input of the command.
    fn write_pick(&mut self, pick: usize) {
        let mut stdin = self.stdin.take().expect("the command must take input");
        writeln!(stdin, "{pick}").expect("the pick must go to the command");
        stdin.flush().expect("the pick must reach the command");
        drop(stdin);
    }

    /// Wait for the command to end inside the budget.
    ///
    /// Returns `None` when the command still runs at the end of the budget.
    fn wait(&mut self, budget: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + budget;
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => return None,
            }
        }
    }

    /// Collect the end state of the command.
    ///
    /// `bound` names the wait that produced `status`. The value reaches
    /// the assertion message of a case that expected an end.
    ///
    /// A command that still runs gets a kill first. The two pipes then
    /// reach their end, and both reader threads finish. The call joins
    /// them before it reads the buffers. A snapshot before the join can
    /// miss the tail of the output. A negative scan on that snapshot is a
    /// false green.
    fn end(&mut self, status: Option<ExitStatus>, bound: Duration) -> CommandEnd {
        if status.is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        // The command holds the write end of both pipes. It has exited
        // now, so both reader threads reach the end of their stream.
        if let Some(handle) = self.stdout_reader.take() {
            super::join_reader(handle, "command stdout");
        }
        if let Some(handle) = self.stderr_reader.take() {
            super::join_reader(handle, "command stderr");
        }
        CommandEnd {
            status,
            bound,
            stdout: self.stdout_snapshot(),
            stderr: self.stderr_snapshot(),
            stdout_bytes: self.stdout_bytes_snapshot(),
            stderr_bytes: self.stderr_bytes_snapshot(),
        }
    }
}

impl Drop for RunningCommand {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

// ---------------------------------------------------------------------------
// The steps of the flow
// ---------------------------------------------------------------------------

/// Start the dialer command of the flow.
fn spawn_dialer(
    data_dir: &Path,
    peer: &str,
    network: Option<&str>,
    command: DialerCommand,
) -> RunningCommand {
    let mut process = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"));
    process.env_remove("RUST_LOG");
    process.env("LPTR_DATA_DIR", data_dir).env("LC_ALL", "C");
    match (command, network) {
        (DialerCommand::ControlRequest, Some(name)) => {
            process.args(["control", "request", "--network", name, peer])
        }
        (DialerCommand::ControlRequest, None) => process.args(["control", "request", peer]),
        (DialerCommand::GrantAdd, Some(name)) => {
            process.args(["grant", "add", "--network", name, peer])
        }
        (DialerCommand::GrantAdd, None) => process.args(["grant", "add", peer]),
    };
    let child = process
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the dialer command must start");
    RunningCommand::new(child)
}

/// The result of the poll for the inbound request on the target.
struct RequestPoll {
    /// The request identifier and the view that showed it.
    ///
    /// The value is `None` when no call of the poll found a request.
    found: Option<(String, String)>,
    /// The raw output of every call, one entry per stream.
    captures: Vec<(String, Vec<u8>)>,
}

/// Poll `lptr grant requests` on the target until the request appears.
///
/// The result keeps the raw output of every call, on both streams. A leak
/// scan reads those bytes. The parsed view of the call that found the
/// request serves the request identifier.
fn wait_for_request(data_dir: &Path, budget: Duration) -> RequestPoll {
    let deadline = Instant::now() + budget;
    let mut captures: Vec<(String, Vec<u8>)> = Vec::new();
    let mut call = 0usize;
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_secs(2));
        let output = super::lptr_cmd(data_dir)
            .env("LC_ALL", "C")
            .args(["grant", "requests"])
            .timeout(Duration::from_secs(20))
            .output()
            .expect("grant requests must run");
        call += 1;
        captures.push((
            format!("the output of request poll {call}"),
            output.stdout.clone(),
        ));
        captures.push((
            format!("the errors of request poll {call}"),
            output.stderr.clone(),
        ));
        let view = String::from_utf8_lossy(&output.stdout).into_owned();
        if let Some(id) = view.lines().find_map(request_id_of) {
            return RequestPoll {
                found: Some((id, view)),
                captures,
            };
        }
    }
    RequestPoll {
        found: None,
        captures,
    }
}

/// Return the request identifier at the start of a row.
///
/// A request identifier is eight hexadecimal characters.
fn request_id_of(line: &str) -> Option<String> {
    let first = line.split_whitespace().next()?;
    if first.len() == 8 && first.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(first.to_string())
    } else {
        None
    }
}

/// Start `lptr grant allow` on the target.
fn spawn_access_allow(data_dir: &Path, request_id: &str) -> RunningCommand {
    let child = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", data_dir)
        .env("LC_ALL", "C")
        .args(["grant", "allow", request_id])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("grant allow must start");
    RunningCommand::new(child)
}

/// Read the three card lines of the target.
///
/// The command prints the cards and then the prompt for the pick.
fn read_cards(allow: &RunningCommand, budget: Duration) -> Vec<String> {
    let deadline = Instant::now() + budget;
    let mut cards = Vec::new();
    while Instant::now() < deadline {
        match allow.lines.recv_timeout(Duration::from_millis(500)) {
            Ok(line) => {
                if line.contains("Pick") {
                    break;
                }
                if line.starts_with("1)") || line.starts_with("2)") || line.starts_with("3)") {
                    cards.push(line);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    cards
}

/// Read the peer line and the symbol line of the requester.
///
/// The requester prints its symbols before the target picks. An overlay
/// link prints one `peer:` line first. It learns the identity of the peer
/// from the key of the handshake. The first value of the two holds that
/// line, or an empty text when the flow printed none.
fn read_triple(request: &RunningCommand, budget: Duration) -> (String, String) {
    let deadline = Instant::now() + budget;
    let mut peer_line = String::new();
    while Instant::now() < deadline {
        match request.lines.recv_timeout(Duration::from_millis(500)) {
            Ok(line) if line.starts_with("peer:") => peer_line = line,
            Ok(line) if !line.trim().is_empty() => return (peer_line, line),
            Ok(_) => continue,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    (peer_line, String::new())
}
