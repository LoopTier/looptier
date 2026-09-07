//! No secret of a session leaves the service.
//!
//! The specification forbids a session secret or a signature in a log,
//! in output, or in an IPC reply. The unit cases of the channel cover one
//! handshake in one process. This case covers the process boundary: two
//! real services pair, ping, and then answer every request of the local
//! interface. The scan reads the whole log and every reply byte.
//!
//! The command line needs no scan of its own. It renders its output from
//! the reply, and it holds no key. The two channels of this case
//! therefore cover the rule for the whole service.

mod support;

use std::sync::{Arc, Mutex};

use data_encoding::{BASE32_NOPAD, BASE64};
use lptr_daemon::router;
use lptr_identity::DeviceSigner;
use lptr_ipc::{
    CMD_ACCESS_REQUESTS, CMD_NETWORK_LIST, CMD_NETWORK_LOCAL, CMD_PATHS, CMD_PING, CMD_POINT_LIST,
    CMD_SELF, CMD_SERVICE_INFO, CMD_STATUS, PointParams, encode_body, write_msg,
};
use support::external_signer::ExternalSigner;
use support::live_pair::{Service, holds_bytes, pair_the_two, ping_the_target};
use support::recording_signer::{RECORDING_SIGNER_TYPE, RecordingSigner};
use tempfile::TempDir;

/// The display name of the requester of this case.
const REQUESTER_NAME: &str = "Recorder A";

/// The display name of the target of this case.
const TARGET_NAME: &str = "Recorder B";

// ---------------------------------------------------------------------------
// Log capture
// ---------------------------------------------------------------------------

/// The captured lines of the case.
type Lines = Arc<Mutex<Vec<String>>>;

/// A subscriber that keeps the text of every event.
struct CaptureSubscriber {
    /// One line per event: the level and the fields.
    lines: Lines,
}

/// A field visitor that writes one event into one line.
struct LineVisitor(String);

impl tracing::field::Visit for LineVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}={value:?} ", field.name()));
    }
}

impl tracing::Subscriber for CaptureSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut visitor = LineVisitor(format!("{} ", event.metadata().level()));
        event.record(&mut visitor);
        if let Ok(mut lines) = self.lines.lock() {
            lines.push(visitor.0);
        }
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

/// Return every captured line as one text.
fn captured(lines: &Lines) -> String {
    lines.lock().expect("the capture lock must hold").join("\n")
}

// ---------------------------------------------------------------------------
// The scan
// ---------------------------------------------------------------------------

/// Assert that a byte string holds a secret in none of five forms.
///
/// The forms are base64, base32 without padding, hexadecimal, the decimal
/// list of `Debug`, and the raw bytes.
fn assert_no_secret(haystack: &[u8], secret: &[u8], label: &str) {
    let text = String::from_utf8_lossy(haystack).to_string();
    let lower = text.to_ascii_lowercase();
    let base64 = BASE64.encode(secret);
    let base32 = BASE32_NOPAD.encode(secret).to_ascii_lowercase();
    let hex: String = secret.iter().map(|byte| format!("{byte:02x}")).collect();
    let decimal = format!("{secret:?}");

    assert!(
        !text.contains(&base64),
        "{label} must hold no secret in the base64 form"
    );
    assert!(
        !lower.contains(&base32),
        "{label} must hold no secret in the base32 form"
    );
    assert!(
        !lower.contains(&hex),
        "{label} must hold no secret in the hexadecimal form"
    );
    assert!(
        !text.contains(&decimal),
        "{label} must hold no secret in the decimal form"
    );
    assert!(
        !holds_bytes(haystack, secret),
        "{label} must hold no secret as raw bytes"
    );
}

/// Build a recording signer over a key that lives outside the core.
///
/// The call returns the recorder and the directory of its key store. The
/// caller keeps the directory for the life of the case.
fn recording_signer() -> (Arc<RecordingSigner>, TempDir) {
    let key_dir = TempDir::new().expect("the key store directory must open");
    let inner: Arc<dyn DeviceSigner> =
        Arc::new(ExternalSigner::open(key_dir.path()).expect("the key must open"));
    (Arc::new(RecordingSigner::new(inner)), key_dir)
}

/// Ask one service for every request that needs no stream, and return the
/// reply bytes of each one.
///
/// The bytes are the bytes of the socket: the length header and the CBOR
/// payload of the reply.
async fn every_reply(service: &Service, peer_prefix: &str) -> Vec<(String, Vec<u8>)> {
    let point = encode_body(&PointParams {
        point: peer_prefix.to_string(),
    })
    .expect("the parameters must encode");
    let requests: Vec<(&str, Vec<u8>)> = vec![
        (CMD_SELF, Vec::new()),
        (CMD_STATUS, Vec::new()),
        (CMD_SERVICE_INFO, Vec::new()),
        (CMD_POINT_LIST, Vec::new()),
        (CMD_ACCESS_REQUESTS, Vec::new()),
        (CMD_NETWORK_LIST, Vec::new()),
        (CMD_NETWORK_LOCAL, Vec::new()),
        (CMD_PING, point.clone()),
        (CMD_PATHS, point),
    ];

    let mut replies = Vec::new();
    for (cmd, params) in requests {
        let reply = router::route(&service.daemon, cmd, &params).await;
        let mut bytes: Vec<u8> = Vec::new();
        write_msg(&mut bytes, &reply)
            .await
            .expect("the reply must encode");
        assert!(!bytes.is_empty(), "the reply of {cmd} must hold bytes");
        replies.push((cmd.to_string(), bytes));
    }
    replies
}

/// No signature and no pairing material leaves the two services.
///
/// Two services start on recording signers through the signer
/// constructor. They pair, they ping, and they then answer every request
/// of the local interface. The case holds every DER signature of both
/// signers and the exporter material of both ends. None of them may
/// appear in the log or in any reply, in five written forms or raw.
///
/// The daemon layer holds no key material of its own. The identity gives
/// the public key and the signer handle only. A reply can therefore carry
/// a secret only after a new leak reaches this layer. The scan of the
/// replies guards that boundary.
///
/// Falsification: log the signature with `tracing::debug!` in
/// `EcdsaP256Signer::sign` (`lptr-secure/src/signer_key.rs`). The scan of
/// the log then goes RED.
#[tokio::test]
async fn no_secret_in_the_log_or_a_reply() {
    let (recorder_a, _key_dir_a) = recording_signer();
    let (recorder_b, _key_dir_b) = recording_signer();

    let lines: Lines = Arc::new(Mutex::new(Vec::new()));
    let guard = tracing::subscriber::set_default(CaptureSubscriber {
        lines: Arc::clone(&lines),
    });

    let requester = Service::with_signer(
        RECORDING_SIGNER_TYPE,
        Arc::clone(&recorder_a) as Arc<dyn DeviceSigner>,
        REQUESTER_NAME,
    );
    let target = Service::with_signer(
        RECORDING_SIGNER_TYPE,
        Arc::clone(&recorder_b) as Arc<dyn DeviceSigner>,
        TARGET_NAME,
    );

    let materials = pair_the_two(&requester, &target).await;
    let rtt = ping_the_target(&requester, &target).await;
    assert!(rtt.as_nanos() > 0, "the probe must measure a round trip");

    let requester_replies = every_reply(&requester, &target.device_id().short()).await;
    let target_replies = every_reply(&target, &requester.device_id().short()).await;

    // The scan must read real content. The `self` reply carries the Point
    // ID of the service, so an empty or wrong buffer shows here.
    let self_reply = requester_replies
        .iter()
        .find(|(cmd, _)| cmd == CMD_SELF)
        .map(|(_, bytes)| bytes.clone())
        .expect("the requester must answer the self request");
    assert!(
        holds_bytes(&self_reply, requester.device_id().full().as_bytes()),
        "the self reply must carry the Point ID of the requester"
    );

    drop(guard);
    let log = captured(&lines);

    // The scan says nothing about an empty log. Both ends write the
    // record of their completed handshakes.
    for role in ["role=dial", "role=listen"] {
        assert!(log.contains(role), "the log must hold {role}: {log}");
    }

    // Collect the secrets. Both ends sign every handshake, so both
    // recorders must hold signatures. An empty recorder would make the
    // scan below say nothing.
    let mut secrets: Vec<Vec<u8>> = Vec::new();
    for (recorder, role) in [(&recorder_a, "requester"), (&recorder_b, "target")] {
        let signatures = recorder.signatures();
        assert!(
            signatures.len() >= 2,
            "the {role} must sign the pairing and the paired handshake"
        );
        secrets.extend(signatures);
    }
    assert_eq!(
        materials.requester, materials.target,
        "both ends must export one material"
    );
    secrets.push(materials.requester);
    secrets.push(materials.target);

    for secret in &secrets {
        assert_no_secret(log.as_bytes(), secret, "the service log");
        for (cmd, bytes) in requester_replies.iter().chain(target_replies.iter()) {
            assert_no_secret(bytes, secret, &format!("the {cmd} reply"));
        }
    }
}
