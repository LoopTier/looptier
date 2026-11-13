//! Cases of the `agent` stream against a real Service and a raw peer.
//!
//! The Target is a real Service with a grant for the Controller. The
//! Controller end of the Session is a raw peer that the case drives
//! frame by frame, with the messages of the agent stream. A hostile peer
//! can send what the `lptr` Controller never sends.

mod common;

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::{Arc, Mutex};

use common::exec::ExecFixture;
use lptr_cap_agent::agent_msg::{AgentMsg, MAX_BODY_BYTES, decode, encode};
use lptr_secure::mux::MuxEvent;
use tracing_subscriber::util::SubscriberInitExt;

/// The purpose of the agent stream.
const AGENT: &str = "agent";

/// A log sink that keeps every byte of the captured log.
#[derive(Clone)]
struct LogSink(Arc<Mutex<Vec<u8>>>);

impl LogSink {
    /// Capture the debug log of every thread of this test process.
    ///
    /// The runner gives each test its own process, so the global
    /// subscriber reaches this case alone.
    fn install() -> Self {
        let sink = Self(Arc::new(Mutex::new(Vec::new())));
        let writer = sink.clone();
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new("debug"))
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish()
            .try_init()
            .expect("the log capture must install");
        sink
    }

    /// The lines of the captured log that hold every one of `texts`.
    fn lines_with(&self, texts: &[&str]) -> Vec<String> {
        let bytes = self.0.lock().unwrap_or_else(|held| held.into_inner());
        String::from_utf8_lossy(&bytes)
            .lines()
            .filter(|line| texts.iter().all(|text| line.contains(text)))
            .map(str::to_string)
            .collect()
    }
}

impl Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut out = self.0.lock().unwrap_or_else(|held| held.into_inner());
        out.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Open one agent stream and check that the gate admits it.
async fn open_agent(fixture: &mut ExecFixture) -> u32 {
    let stream_id = fixture.open(AGENT).await;
    assert_eq!(
        fixture.gate_answer(stream_id).await,
        None,
        "the gate must admit the agent stream"
    );
    stream_id
}

/// Read every answer body of one stream until the Target closes it.
///
/// The call gives the credit of each body back, so a long listing keeps
/// flowing. Each answer comes with the length of its body.
async fn answers(fixture: &mut ExecFixture, stream_id: u32) -> Vec<(usize, AgentMsg)> {
    let mut out = Vec::new();
    loop {
        match fixture.next_event().await {
            MuxEvent::Data {
                stream_id: id,
                data,
            } if id == stream_id => {
                let length = u32::try_from(data.len()).expect("a body fits u32");
                fixture.grant_credit(stream_id, length).await;
                out.push((data.len(), decode(&data).expect("the answer decodes")));
            }
            MuxEvent::StreamClosed { stream_id: id } if id == stream_id => return out,
            _ => continue,
        }
    }
}

/// Plant a registry of `count` custom entries in the data folder.
///
/// The executable is `/usr/bin/true`, so each probe checks the path and runs
/// nothing.
fn plant_entries(fixture: &ExecFixture, count: usize) {
    let agents: Vec<serde_json::Value> = (0..count)
        .map(|index| {
            serde_json::json!({
                "id": format!("agent-{index:04}"),
                "type": "custom",
                "name": format!("Agent number {index}"),
                "exec": "/usr/bin/true",
                "created": 1_761_955_200u64,
            })
        })
        .collect();
    let file = serde_json::json!({ "v": 1, "agents": agents });
    std::fs::write(
        fixture.daemon.agent().registry_path(),
        serde_json::to_vec(&file).expect("the registry encodes"),
    )
    .expect("the plant");
}

/// A body that is no CBOR map closes the Session as a protocol
/// violation.
///
/// The peer sends one byte on an admitted agent stream. The stream task
/// reports the violation, and the Session ends with the reason
/// `protocol_violation`. No registry file exists afterwards.
///
/// Falsification: let `AgentService::run` close the stream in place of
/// the report. The Session then stays, and the test goes RED.
#[tokio::test]
async fn a_malformed_agent_body_closes_the_session() {
    let log = LogSink::install();
    let mut fixture = ExecFixture::start().await;
    let stream_id = open_agent(&mut fixture).await;
    fixture.send_body(stream_id, &[0x01]).await;
    assert!(
        fixture.session_ended().await,
        "the violation must end the Session"
    );
    assert!(
        !log.lines_with(&["the owner of the stream reported a protocol violation"])
            .is_empty(),
        "the stream task reports the violation"
    );
    assert!(
        !log.lines_with(&["linked session closed", "protocol_violation"])
            .is_empty(),
        "the Session closes with the protocol-violation reason"
    );
    assert!(!fixture.daemon.agent().registry_path().exists());
}

/// A well-formed request that breaks a rule gets its error, and the
/// Session stays.
///
/// An `agent_add` with the ID `-bad` gets `error { invalid_params, id }`,
/// and the stream closes. A raw `agent_add` with 65 arguments passes the
/// frame but not the codec bound. It gets `error { invalid_params, args }`.
/// The Session then serves a listing of 2 000 planted entries. The
/// listing arrives in more than one body of at most one frame body each.
/// The last part carries `more: false`, and the rows join to the 2 000
/// entries in order.
///
/// Falsification: let `AgentService::run` report a violation for a
/// request over a bound. The second stream then ends the Session, and the
/// listing never comes.
#[tokio::test]
async fn a_request_with_a_bad_id_gets_invalid_params() {
    let mut fixture = ExecFixture::start().await;
    fixture
        .daemon
        .agent()
        .set_search(lptr_cap_agent::probe::SearchEnv::default());
    let add = |id: &str, args: Vec<String>| AgentMsg::AgentAdd {
        id: id.to_string(),
        agent_type: "codex".to_string(),
        name: "Bad".to_string(),
        exec: None,
        fields: BTreeMap::new(),
        args,
        env: BTreeMap::new(),
    };

    let stream_id = open_agent(&mut fixture).await;
    let body = encode(&add("-bad", Vec::new())).expect("the request encodes");
    fixture.send_body(stream_id, &body).await;
    let got: Vec<AgentMsg> = answers(&mut fixture, stream_id)
        .await
        .into_iter()
        .map(|(_, message)| message)
        .collect();
    assert_eq!(
        got,
        [AgentMsg::Error {
            code: "invalid_params".to_string(),
            detail: Some("id".to_string()),
        }],
        "the bad ID gets its error, and the stream closes"
    );

    let stream_id = open_agent(&mut fixture).await;
    let mut raw = Vec::new();
    ciborium::into_writer(&add("ok-1", vec!["a".to_string(); 65]), &mut raw)
        .expect("the raw body writes");
    fixture.send_body(stream_id, &raw).await;
    let got: Vec<AgentMsg> = answers(&mut fixture, stream_id)
        .await
        .into_iter()
        .map(|(_, message)| message)
        .collect();
    assert_eq!(
        got,
        [AgentMsg::Error {
            code: "invalid_params".to_string(),
            detail: Some("args".to_string()),
        }],
        "a request over a codec bound gets its error"
    );
    assert!(
        !fixture.daemon.agent().registry_path().exists(),
        "no refusal writes the registry"
    );

    plant_entries(&fixture, 2_000);
    let stream_id = open_agent(&mut fixture).await;
    let body = encode(&AgentMsg::AgentList {}).expect("the request encodes");
    fixture.send_body(stream_id, &body).await;
    let parts = answers(&mut fixture, stream_id).await;
    assert!(parts.len() > 1, "the listing needs more than one body");
    let last = parts.len() - 1;
    let mut ids = Vec::new();
    for (index, (length, message)) in parts.into_iter().enumerate() {
        assert!(
            length <= MAX_BODY_BYTES,
            "part {index} holds {length} bytes"
        );
        let (list, more) = match message {
            AgentMsg::Agents { list, more } if index == 0 => (list, more),
            AgentMsg::AgentsMore { list, more } if index > 0 => (list, more),
            other => panic!("part {index} is {other:?}"),
        };
        assert_eq!(more, index < last, "part {index}");
        ids.extend(list.into_iter().map(|row| row.id));
    }
    let expected: Vec<String> = (0..2_000)
        .map(|index| format!("agent-{index:04}"))
        .collect();
    assert_eq!(ids, expected, "the rows join in order");
    let peer = fixture.peer_id();
    assert!(
        fixture
            .daemon
            .sessions()
            .lock()
            .expect("the table lock must hold")
            .get(&peer)
            .is_some(),
        "the Session stays"
    );
}

/// The bodies of one send to the session `task-1`: `parts` blocks of the
/// largest size. The last body carries `more: last_more`.
fn send_bodies(parts: usize, last_more: bool) -> Vec<Vec<u8>> {
    use lptr_cap_agent::agent_msg::MAX_SEND_BLOCK_BYTES;
    (0..parts)
        .map(|index| {
            let data = vec![b'z'; MAX_SEND_BLOCK_BYTES];
            let more = index + 1 < parts || last_more;
            let message = if index == 0 {
                AgentMsg::AgentSessionSend {
                    session: "task-1".to_string(),
                    data,
                    more,
                    paste: false,
                }
            } else {
                AgentMsg::AgentSessionSendMore { data, more }
            };
            encode(&message).expect("the part encodes")
        })
        .collect()
}

/// Read the answers of one stream until the Target closes it, with a
/// bound for each frame.
async fn answers_within(
    fixture: &mut ExecFixture,
    stream_id: u32,
    bound: std::time::Duration,
) -> Vec<AgentMsg> {
    let mut out = Vec::new();
    loop {
        match fixture.next_event_within(bound).await {
            MuxEvent::Data {
                stream_id: id,
                data,
            } if id == stream_id => out.push(decode(&data).expect("the answer decodes")),
            MuxEvent::StreamClosed { stream_id: id } if id == stream_id => return out,
            _ => continue,
        }
    }
}

/// The refusal of the prompt bytes of a send.
fn data_refusal() -> AgentMsg {
    AgentMsg::Error {
        code: "invalid_params".to_string(),
        detail: Some("data".to_string()),
    }
}

/// A prompt whose parts pass 1 000 000 bytes is refused at once.
///
/// The peer sends 31 parts of 32 768 bytes, and the last part ends the
/// prompt. The parts hold 1 015 808 bytes. The Target answers
/// `invalid_params` with the detail `data` and closes the stream. The
/// answer comes at the part that passes the bound, long before the bound
/// of a part. A prompt of 30 parts stays under the bound: its answer is
/// `session_not_found`, because no session `task-1` exists.
///
/// Falsification: drop the size check of `read_prompt` in
/// `agent_session.rs`. The Target then takes the whole prompt and
/// answers `session_not_found`, and the test goes RED.
#[tokio::test]
async fn a_prompt_over_the_bound_is_refused() {
    let mut fixture = ExecFixture::start().await;
    let stream_id = open_agent(&mut fixture).await;
    let started = std::time::Instant::now();
    for body in send_bodies(31, false) {
        fixture.send_body(stream_id, &body).await;
    }
    let bound = std::time::Duration::from_secs(8);
    let got = answers_within(&mut fixture, stream_id, bound).await;
    assert_eq!(got, [data_refusal()], "the prompt over the bound");
    assert!(
        started.elapsed() < bound,
        "the refusal does not wait for a further part: {:?}",
        started.elapsed()
    );

    let stream_id = open_agent(&mut fixture).await;
    for body in send_bodies(30, false) {
        fixture.send_body(stream_id, &body).await;
    }
    let got = answers_within(&mut fixture, stream_id, bound).await;
    assert_eq!(
        got,
        [AgentMsg::Error {
            code: "session_not_found".to_string(),
            detail: None,
        }],
        "a prompt of 983 040 bytes passes the read"
    );
}

/// A part of a prompt that does not come within 10 s ends the send.
///
/// The peer sends the first block with `more: true` and then nothing.
/// The Target answers `invalid_params` with the detail `data` and closes
/// the stream. The answer comes after the bound of one part, and not
/// long after it.
///
/// Falsification: drop the bound of `read_prompt` in `agent_session.rs`.
/// The Target then waits for the part with no end. No answer comes, and
/// the test goes RED.
#[tokio::test]
async fn a_prompt_part_that_does_not_come_is_refused() {
    let mut fixture = ExecFixture::start().await;
    let stream_id = open_agent(&mut fixture).await;
    let started = std::time::Instant::now();
    for body in send_bodies(1, true) {
        fixture.send_body(stream_id, &body).await;
    }
    let got = answers_within(&mut fixture, stream_id, std::time::Duration::from_secs(18)).await;
    let elapsed = started.elapsed();
    assert_eq!(got, [data_refusal()], "the part that never comes");
    assert!(
        elapsed >= std::time::Duration::from_secs(9),
        "the Target waits the bound of one part: {elapsed:?}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(16),
        "the Target does not wait much longer: {elapsed:?}"
    );
}
