//! Simulation tests for the multiplexer: interleaved streams, injected replay,
//! and XX-session violations.

use lptr_identity::DeviceId;
use lptr_secure::handshake::{ik_initiate, ik_respond, read_preamble};
use lptr_secure::mux::{Mux, MuxEvent};
use lptr_secure::session::Session;
use lptr_secure::{KnownKeys, SecureError};
use tokio::io::duplex;
use x25519_dalek::{PublicKey, StaticSecret};

fn gen_keypair(seed: u8) -> ([u8; 32], [u8; 32], DeviceId) {
    let mut secret = [0u8; 32];
    secret[1] = seed;
    let static_secret = StaticSecret::from(secret);
    let public = PublicKey::from(&static_secret);
    let pub_bytes = public.to_bytes();
    let id = DeviceId::from_public_key(&pub_bytes);
    (secret, pub_bytes, id)
}

struct TestKnownKeys {
    keys: Vec<[u8; 32]>,
}
impl KnownKeys for TestKnownKeys {
    fn is_known(&self, static_key: &[u8; 32]) -> bool {
        self.keys.contains(static_key)
    }
}

/// Build a paired session between two peers over tokio duplex streams.
async fn paired_sessions() -> (Session, Session) {
    let (secret_a, pub_a, id_a) = gen_keypair(80);
    let (secret_b, pub_b, id_b) = gen_keypair(81);

    let known_b = TestKnownKeys { keys: vec![pub_a] };

    let (mut client, mut server) = duplex(65536);

    let init = tokio::spawn(async move {
        let transport = ik_initiate(&mut client, &secret_a, &pub_b, &id_b)
            .await
            .expect("IK initiator must succeed");
        Session::new(id_b, transport, true)
    });

    let resp = tokio::spawn(async move {
        let (_, preamble) = read_preamble(&mut server).await.unwrap();
        let transport = ik_respond(&mut server, &secret_b, &preamble, &known_b)
            .await
            .expect("IK responder must succeed");
        Session::new(id_a, transport, false)
    });

    let session_a = init.await.unwrap();
    let session_b = resp.await.unwrap();
    (session_a, session_b)
}

/// Two interleaved streams transfer data with per-stream order intact.
/// Data is delivered through MuxEvent::Data; the stream buffer is not used
/// on the event path.
#[tokio::test]
async fn two_streams_interleaved() {
    let (mut sess_a, mut sess_b) = paired_sessions().await;

    // A opens two streams (odd IDs: 1 and 3).
    let s1 = sess_a.mux_mut().open_stream().unwrap();
    let s3 = sess_a.mux_mut().open_stream().unwrap();
    assert_eq!(s1, 1);
    assert_eq!(s3, 3);

    // Send OPEN_STREAM for both.
    let open1 = sess_a.mux().build_open_stream(s1, "stream-1").unwrap();
    let open3 = sess_a.mux().build_open_stream(s3, "stream-3").unwrap();

    let ct_open1 = sess_a.encrypt(&open1).unwrap();
    let ct_open3 = sess_a.encrypt(&open3).unwrap();

    // B receives the opens.
    let pt_open1 = sess_b.decrypt(&ct_open1).unwrap();
    let pt_open3 = sess_b.decrypt(&ct_open3).unwrap();
    sess_b.mux_mut().process_frame(&pt_open1).unwrap();
    sess_b.mux_mut().process_frame(&pt_open3).unwrap();

    // Interleave data: s1 chunk 1, s3 chunk 1, s1 chunk 2, s3 chunk 2.
    let data: &[(u32, &[u8])] = &[
        (s1, b"s1-first"),
        (s3, b"s3-first"),
        (s1, b"s1-second"),
        (s3, b"s3-second"),
    ];

    let mut s1_received = Vec::new();
    let mut s3_received = Vec::new();

    for (stream_id, payload) in data {
        let frame = sess_a.mux().build_data_frame(*stream_id, payload).unwrap();
        let ct = sess_a.encrypt(&frame).unwrap();
        let pt = sess_b.decrypt(&ct).unwrap();
        let event = sess_b.mux_mut().process_frame(&pt).unwrap().unwrap();
        match event {
            MuxEvent::Data {
                stream_id: sid,
                data: d,
            } => {
                if sid == s1 {
                    s1_received.extend_from_slice(&d);
                } else if sid == s3 {
                    s3_received.extend_from_slice(&d);
                }
            }
            other => panic!("expected Data event, got {other:?}"),
        }
    }

    // Verify per-stream order.
    assert_eq!(s1_received, b"s1-firsts1-second");
    assert_eq!(s3_received, b"s3-firsts3-second");
}

/// Injected replay: the same ciphertext frame decrypted twice fails.
/// After the failure, the session is permanently closed: subsequent encrypt
/// and decrypt calls return SessionFailed.
#[tokio::test]
async fn injected_replay_closes_session() {
    let (mut sess_a, mut sess_b) = paired_sessions().await;

    // A opens a stream and sends one DATA frame.
    let s1 = sess_a.mux_mut().open_stream().unwrap();
    let open = sess_a.mux().build_open_stream(s1, "test").unwrap();
    let ct_open = sess_a.encrypt(&open).unwrap();
    let pt_open = sess_b.decrypt(&ct_open).unwrap();
    sess_b.mux_mut().process_frame(&pt_open).unwrap();

    let frame = sess_a.mux().build_data_frame(s1, b"payload").unwrap();
    let ct = sess_a.encrypt(&frame).unwrap();

    // First decryption succeeds.
    let pt = sess_b.decrypt(&ct).unwrap();
    sess_b.mux_mut().process_frame(&pt).unwrap();

    // Replay: the same ciphertext fails (nonce violation).
    let replay_result = sess_b.decrypt(&ct);
    assert!(
        matches!(replay_result, Err(SecureError::DecryptionFailed)),
        "replay must fail with DecryptionFailed: {replay_result:?}"
    );

    // The session must be permanently closed.
    assert!(
        sess_b.is_failed(),
        "session must be marked as failed after a decrypt error"
    );

    // Subsequent decrypt must return SessionFailed.
    let frame2 = sess_a.mux().build_data_frame(s1, b"more").unwrap();
    let ct2 = sess_a.encrypt(&frame2).unwrap();
    let result = sess_b.decrypt(&ct2);
    assert!(
        matches!(result, Err(SecureError::SessionFailed)),
        "decrypt after failure must return SessionFailed: {result:?}"
    );

    // Subsequent encrypt must also return SessionFailed.
    let frame3 = sess_b.mux().build_data_frame(s1, b"reply").unwrap();
    let result = sess_b.encrypt(&frame3);
    assert!(
        matches!(result, Err(SecureError::SessionFailed)),
        "encrypt after failure must return SessionFailed: {result:?}"
    );
}

/// XX session violations: second stream, PING on pairing-only.
#[tokio::test]
async fn xx_session_violations() {
    // Build a pairing-only mux (simulates XX session).
    let mut mux = Mux::new(false, true);
    let helper = Mux::new(true, false);

    // First stream opens: allowed.
    let open1 = helper.build_open_stream(1, "pairing").unwrap();
    mux.process_frame(&open1).unwrap();

    // Second stream: violation.
    let open2 = helper.build_open_stream(3, "extra").unwrap();
    let result = mux.process_frame(&open2);
    assert!(
        matches!(result, Err(SecureError::ProtocolViolation { .. })),
        "second stream must be a violation: {result:?}"
    );

    // PING on pairing-only: violation.
    let mut mux2 = Mux::new(false, true);
    let ping_result = mux2.build_ping(42);
    assert!(
        matches!(ping_result, Err(SecureError::ProtocolViolation { .. })),
        "PING on pairing-only must be a violation"
    );
}
