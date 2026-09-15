//! Simulation cases of the channel over a modelled network.
//!
//! These cases run on `turmoil`. The framework replaces the network with a
//! deterministic model. Every host runs on one thread, and the clock moves
//! only when the simulation steps it. A ten-second deadline therefore costs
//! no real time.
//!
//! The handshake drivers take any stream that reads and writes. The
//! simulated TCP types of `turmoil` satisfy that bound, so the cases drive
//! the real drivers over the modelled network.
//!
//! The dependency is a development dependency of this crate. No production
//! build carries it.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use lptr_identity::{DeviceId, DeviceSigner, SoftwareSigner};
use lptr_secure::config::client_config;
use lptr_secure::session::{read_frame, write_frame};
use lptr_secure::verifier::{ClientPolicy, LinkGate, TrustLookup, TrustState};
use lptr_secure::{
    DialKind, KeyUpdatePolicy, SecureError, ServerConfigs, TIME_TRIGGER, accept, connect,
};
use turmoil::net::{TcpListener, TcpStream};

// ---------------------------------------------------------------------------
// The simulation frame
// ---------------------------------------------------------------------------

/// The port that every listener host of these cases binds.
const PORT: u16 = 9080;

/// The one-way latency of every modelled link.
///
/// The value is fixed at both ends of the range, so the message order of a
/// case never changes.
const LATENCY: Duration = Duration::from_millis(10);

/// How long one simulation may run in modelled time.
const SIM_DURATION: Duration = Duration::from_secs(120);

/// The random seed of every simulation.
const SEED: u64 = 20260907;

/// The handshake deadline of the specification, in seconds.
///
/// The case holds the number of the specification, not the constant of
/// the crate. A change of that constant must therefore fail a case.
const DEADLINE_SECS: u64 = 10;

/// How long a case waits past the handshake deadline.
const PAST_DEADLINE: Duration = Duration::from_secs(DEADLINE_SECS + 2);

/// When the network drops the link of the handshake case.
///
/// The handshake needs more than two round trips, so a drop at this point
/// lands inside it.
const DROP_AT: Duration = Duration::from_millis(15);

/// How long a case waits for a host to write its report line.
const SETTLE: Duration = Duration::from_millis(100);

/// The payload of one test frame.
const FRAME_PAYLOAD: usize = 256;

/// The lowered volume trigger of the key update case, in bytes.
const CASE_BYTES_TRIGGER: u64 = 64;

/// How long the key update case waits for an answer of the peer.
const ANSWER_BOUND: Duration = Duration::from_secs(5);

/// Build a simulation with a fixed latency and a fixed seed.
fn simulation() -> turmoil::Sim<'static> {
    turmoil::Builder::new()
        .min_message_latency(LATENCY)
        .max_message_latency(LATENCY)
        .simulation_duration(SIM_DURATION)
        .rng_seed(SEED)
        .build()
}

/// The lines that a host reports to the case.
///
/// Every host of a simulation runs on the thread of the case, so one lock
/// carries the report back.
type Report = Arc<Mutex<Vec<String>>>;

/// Return an empty report.
fn report() -> Report {
    Arc::new(Mutex::new(Vec::new()))
}

/// Add one line to the report of a host.
fn note(report: &Report, line: String) {
    if let Ok(mut lines) = report.lock() {
        lines.push(line);
    }
}

/// Return the lines of a report as one text.
fn lines_of(report: &Report) -> Vec<String> {
    report.lock().expect("the report lock must hold").clone()
}

// ---------------------------------------------------------------------------
// The two ends of a case
// ---------------------------------------------------------------------------

/// A trust store over a fixed set of keys.
struct TestTrust {
    /// The keys that answer `Known`.
    known: Vec<Vec<u8>>,
}

impl TrustLookup for TestTrust {
    fn lookup(&self, spki_der: &[u8]) -> TrustState {
        if self.known.iter().any(|key| key == spki_der) {
            TrustState::Known
        } else {
            TrustState::Unknown
        }
    }
}

/// A link gate that refuses every link dial.
struct ClosedGate;

impl LinkGate for ClosedGate {
    fn may_link_now(&self) -> bool {
        false
    }
}

/// One end of a case: a signer and its public key.
struct Party {
    /// The device signer of this end.
    signer: Arc<SoftwareSigner>,
    /// The SubjectPublicKeyInfo DER of the signer key.
    spki: Vec<u8>,
}

impl Party {
    /// Build an end with a fresh key.
    fn new() -> Self {
        let signer = Arc::new(SoftwareSigner::generate().expect("the key must generate"));
        let spki = signer.public_key().into_bytes();
        Self { signer, spki }
    }

    /// Return the signer as the shared interface.
    fn signer(&self) -> Arc<dyn DeviceSigner> {
        Arc::clone(&self.signer) as Arc<dyn DeviceSigner>
    }

    /// Return the Device ID of this end.
    fn device_id(&self) -> DeviceId {
        DeviceId::from_spki(&self.spki)
    }
}

/// The configurations of one dialer and one listener that trust each other.
struct ConfigSet {
    /// The configuration of the dialer.
    client: Arc<rustls::ClientConfig>,
    /// The configurations of the listener, one per dial intent.
    server: Arc<ServerConfigs>,
}

/// Build the configurations of one linked dialer and one listener.
fn linked_configs() -> ConfigSet {
    let dialer = Party::new();
    let listener = Party::new();
    let client = client_config(dialer.signer(), ClientPolicy::Target(listener.device_id()))
        .expect("the dialer configuration must build");
    let server = ServerConfigs::new(
        listener.signer(),
        Arc::new(TestTrust {
            known: vec![dialer.spki.clone()],
        }),
        Arc::new(ClosedGate),
    )
    .expect("the listener configurations must build");
    ConfigSet {
        client,
        server: Arc::new(server),
    }
}

/// Return one frame of test bytes.
fn test_frame(mark: u8) -> Vec<u8> {
    vec![mark; FRAME_PAYLOAD]
}

// ---------------------------------------------------------------------------
// The cases
// ---------------------------------------------------------------------------

/// Both ends leave the handshake after ten seconds.
///
/// The specification gives a handshake ten seconds from the accept. The
/// case holds one end silent on each side of the channel. The dialer meets
/// a host that accepts the connection and never answers. The listener
/// meets a dialer that opens the connection and never writes.
///
/// The modelled clock moves without real time, so the case runs in
/// milliseconds. It reads the modelled time of the failure, which must
/// reach the deadline and must not pass it by much.
///
/// Falsification: raise `HANDSHAKE_TIMEOUT_SECS` in `lptr-secure` to 30.
/// Both ends then stay in the handshake past the deadline. The dialer
/// waits longer than the case allows, and the listener reports nothing.
/// The case goes RED.
#[test]
fn handshake_deadline() {
    let mut sim = simulation();
    let configs = linked_configs();
    let listener_report = report();

    // A host that accepts the connection and never speaks.
    sim.host("silent", || async {
        let listener = TcpListener::bind(("0.0.0.0", PORT)).await?;
        let (_stream, _peer) = listener.accept().await?;
        std::future::pending::<()>().await;
        Ok(())
    });

    // A host that runs the real listener against a silent dialer.
    let host_configs = Arc::clone(&configs.server);
    let host_report = Arc::clone(&listener_report);
    sim.host("listener", move || {
        let configs = Arc::clone(&host_configs);
        let report = Arc::clone(&host_report);
        async move {
            let listener = TcpListener::bind(("0.0.0.0", PORT)).await?;
            let (stream, _peer) = listener.accept().await?;
            let started = turmoil::elapsed();
            match accept(stream, &configs).await {
                Ok(_) => note(&report, "the listener completed a handshake".to_string()),
                Err(error) => note(
                    &report,
                    format!(
                        "{error} after {} ms",
                        (turmoil::elapsed() - started).as_millis()
                    ),
                ),
            }
            std::future::pending::<()>().await;
            Ok(())
        }
    });

    let client_config = Arc::clone(&configs.client);
    let client_report = Arc::clone(&listener_report);
    sim.client("dialer", async move {
        // The dialer meets the silent host.
        let stream = TcpStream::connect(("silent", PORT)).await?;
        let started = turmoil::elapsed();
        let result = connect(stream, client_config, DialKind::Linked).await;
        let waited = turmoil::elapsed() - started;
        let Err(error) = result else {
            panic!("the silent host must stop the dial");
        };
        assert!(
            matches!(error, SecureError::HandshakeTimeout { .. }),
            "the dial must end on the deadline: {error}"
        );
        assert!(
            waited >= Duration::from_secs(DEADLINE_SECS),
            "the dial must hold the whole deadline, it waited {waited:?}"
        );
        assert!(
            waited < PAST_DEADLINE,
            "the dial must end at the deadline, it waited {waited:?}"
        );

        // The listener meets a silent dialer on the other host.
        let _silent = TcpStream::connect(("listener", PORT)).await?;
        tokio::time::sleep(PAST_DEADLINE).await;
        let lines = lines_of(&client_report);
        assert_eq!(lines.len(), 1, "the listener must report one result");
        assert!(
            lines[0].contains("handshake timed out"),
            "the listener must end on the deadline: {}",
            lines[0]
        );
        Ok(())
    });

    sim.run().expect("the simulation must finish");
}

/// A drop inside the handshake leaves no session on either end.
///
/// The dialer starts a real handshake. The network then drops every
/// message between the two hosts, so neither end reads another byte. Both
/// ends must leave the handshake, and neither may report a session. The
/// case repairs the network and dials again, which must succeed.
///
/// Falsification: remove the deadline from `connect` in `handshake.rs`,
/// for example by a call to `connector.connect` without `timeout_at`. The
/// dial then waits for a message that the network never delivers. The
/// simulation runs out of modelled time, and the case goes RED.
#[test]
fn drop_during_handshake() {
    let mut sim = simulation();
    let configs = linked_configs();
    let listener_report = report();

    let host_configs = Arc::clone(&configs.server);
    let host_report = Arc::clone(&listener_report);
    sim.host("listener", move || {
        let configs = Arc::clone(&host_configs);
        let report = Arc::clone(&host_report);
        async move {
            let listener = TcpListener::bind(("0.0.0.0", PORT)).await?;
            loop {
                let (stream, _peer) = listener.accept().await?;
                match accept(stream, &configs).await {
                    Ok((_stream, outcome)) => note(
                        &report,
                        format!("session with {}", outcome.peer_device_id().short()),
                    ),
                    Err(error) => note(&report, format!("no session: {error}")),
                }
            }
        }
    });

    let first_config = Arc::clone(&configs.client);
    let second_config = Arc::clone(&configs.client);
    let client_report = Arc::clone(&listener_report);
    sim.client("dialer", async move {
        // A task of the dialer drops the link inside the handshake.
        tokio::task::spawn_local(async {
            tokio::time::sleep(DROP_AT).await;
            turmoil::partition("dialer", "listener");
        });

        let stream = TcpStream::connect(("listener", PORT)).await?;
        let Err(error) = connect(stream, first_config, DialKind::Linked).await else {
            panic!("the dropped link must stop the dial");
        };
        assert!(
            matches!(error, SecureError::HandshakeTimeout { .. }),
            "the dropped link must end the dial on the deadline: {error}"
        );

        // The listener must leave the handshake too, with no session.
        tokio::time::sleep(PAST_DEADLINE).await;
        let lines = lines_of(&client_report);
        assert_eq!(lines.len(), 1, "the listener must report one result");
        assert!(
            lines[0].starts_with("no session"),
            "the drop must leave the listener without a session: {}",
            lines[0]
        );

        // The next dial reaches the listener again.
        turmoil::repair("dialer", "listener");
        let stream = TcpStream::connect(("listener", PORT)).await?;
        let (_stream, _outcome) = connect(stream, second_config, DialKind::Linked)
            .await
            .expect("the repaired link must carry a dial");
        // The listener writes its line after its own handshake returns.
        tokio::time::sleep(SETTLE).await;
        let lines = lines_of(&client_report);
        assert_eq!(lines.len(), 2, "the listener must report the second dial");
        assert!(
            lines[1].starts_with("session with"),
            "the second dial must give the listener a session: {}",
            lines[1]
        );
        Ok(())
    });

    sim.run().expect("the simulation must finish");
}

/// A drop inside a key update stops the session.
///
/// The dialer refreshes its send key and puts the KeyUpdate record on the
/// wire. The network drops that record. The simulated transport delivers
/// its segments in order and repeats none. The stream of that connection
/// therefore stops at the gap. The peer reads no further frame, and the
/// dialer gets no answer.
///
/// The session therefore ends. The case then dials again on a new
/// connection, which must carry a full round trip. That is the recovery
/// of the specification: a broken session ends, and the next request
/// builds a new one.
///
/// This case owns the transport. The session task lives one layer above,
/// in the service crate. The case
/// `a_lost_key_update_record_ends_the_session_and_the_next_link_pings`
/// drives that task over the same loss. It observes the close of the
/// session and the reconnect.
///
/// Falsification: remove the `stream.flush()` from
/// `KeyUpdatePolicy::update_if_due` (`keyupdate.rs`). The record then
/// stays in the buffer of the TLS stack while the link is down. The next
/// frame carries it out after the repair, so the peer answers and the
/// case goes RED.
#[test]
fn drop_during_keyupdate() {
    let mut sim = simulation();
    let configs = linked_configs();
    let listener_report = report();

    let host_configs = Arc::clone(&configs.server);
    let host_report = Arc::clone(&listener_report);
    sim.host("listener", move || {
        let configs = Arc::clone(&host_configs);
        let report = Arc::clone(&host_report);
        async move {
            let listener = TcpListener::bind(("0.0.0.0", PORT)).await?;
            loop {
                let (stream, _peer) = listener.accept().await?;
                let configs = Arc::clone(&configs);
                let report = Arc::clone(&report);
                // One task per connection. The stalled connection of this
                // case must not hold the accept loop.
                tokio::task::spawn_local(async move {
                    let Ok((mut tls, _outcome)) = accept(stream, &configs).await else {
                        note(&report, "the handshake failed".to_string());
                        return;
                    };
                    note(&report, "session open".to_string());
                    while let Ok(frame) = read_frame(&mut tls).await {
                        note(&report, format!("frame of {} bytes", frame.len()));
                        if write_frame(&mut tls, &frame).await.is_err() {
                            break;
                        }
                    }
                });
            }
        }
    });

    let first_config = Arc::clone(&configs.client);
    let second_config = Arc::clone(&configs.client);
    let client_report = Arc::clone(&listener_report);
    sim.client("dialer", async move {
        let stream = TcpStream::connect(("listener", PORT)).await?;
        let (mut tls, _outcome) = connect(stream, first_config, DialKind::Linked)
            .await
            .expect("the dial must complete");
        let mut policy = KeyUpdatePolicy::with_triggers(CASE_BYTES_TRIGGER, TIME_TRIGGER);

        // One round trip proves that the session carries frames.
        let first = test_frame(0xa1);
        policy
            .write_frame(&mut tls, &first)
            .await
            .expect("the first frame must go out");
        let echo = read_frame(&mut tls)
            .await
            .expect("the peer must answer the first frame");
        assert_eq!(echo, first, "the answer must hold the frame");

        // The network drops every message. The key update record is lost.
        turmoil::partition("dialer", "listener");
        assert!(
            policy
                .update_if_due(&mut tls)
                .await
                .expect("the key refresh must pass on a live stream"),
            "the first frame must arm the volume trigger"
        );
        turmoil::repair("dialer", "listener");

        // The stream of this connection stops at the lost record.
        let second = test_frame(0xa2);
        policy
            .write_frame(&mut tls, &second)
            .await
            .expect("the write must reach the transport");
        let answered = tokio::time::timeout(ANSWER_BOUND, read_frame(&mut tls)).await;
        assert!(
            answered.is_err(),
            "the lost key update must stop the session"
        );
        drop(tls);

        let lines = lines_of(&client_report);
        assert_eq!(
            lines,
            vec![
                "session open".to_string(),
                format!("frame of {FRAME_PAYLOAD} bytes"),
            ],
            "the peer must read the first frame and no frame after the loss"
        );

        // The next request builds a new session on a new connection.
        let stream = TcpStream::connect(("listener", PORT)).await?;
        let (mut tls, _outcome) = connect(stream, second_config, DialKind::Linked)
            .await
            .expect("the second dial must complete");
        let third = test_frame(0xa3);
        write_frame(&mut tls, &third)
            .await
            .expect("the frame of the new session must go out");
        let echo = read_frame(&mut tls)
            .await
            .expect("the new session must carry the answer");
        assert_eq!(echo, third, "the new session must hold the frame");
        Ok(())
    });

    sim.run().expect("the simulation must finish");
}
