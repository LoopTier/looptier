//! Simulation tests for the multiplexer: interleaved streams, injected replay,
//! XX-session violations, and CBOR recursion-limit enforcement.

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
#[test]
fn xx_session_violations() {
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

/// After a replayed ciphertext triggers a decryption failure, the session
/// drops its Noise transport state. The key material is no longer held.
#[tokio::test]
async fn replay_drops_transport_state() {
    let (mut sess_a, mut sess_b) = paired_sessions().await;

    // A opens a stream and sends one DATA frame.
    let s1 = sess_a.mux_mut().open_stream().unwrap();
    let open = sess_a.mux().build_open_stream(s1, "test").unwrap();
    let ct_open = sess_a.encrypt(&open).unwrap();
    let pt_open = sess_b.decrypt(&ct_open).unwrap();
    sess_b.mux_mut().process_frame(&pt_open).unwrap();

    let frame = sess_a.mux().build_data_frame(s1, b"payload").unwrap();
    let ct = sess_a.encrypt(&frame).unwrap();

    // Transport state exists before the failure.
    assert!(
        sess_b.has_transport(),
        "transport state must exist before failure"
    );

    // First decryption succeeds.
    let pt = sess_b.decrypt(&ct).unwrap();
    sess_b.mux_mut().process_frame(&pt).unwrap();

    // Replay: the same ciphertext fails (nonce violation).
    let replay_result = sess_b.decrypt(&ct);
    assert!(
        matches!(replay_result, Err(SecureError::DecryptionFailed)),
        "replay must fail with DecryptionFailed: {replay_result:?}"
    );

    // The session must be failed AND the transport state must be gone.
    assert!(sess_b.is_failed(), "session must be marked as failed");
    assert!(
        !sess_b.has_transport(),
        "transport state must be dropped after decryption failure"
    );

    // Subsequent decrypt returns SessionFailed (not a panic from missing transport).
    let frame2 = sess_a.mux().build_data_frame(s1, b"more").unwrap();
    let ct2 = sess_a.encrypt(&frame2).unwrap();
    let result = sess_b.decrypt(&ct2);
    assert!(
        matches!(result, Err(SecureError::SessionFailed)),
        "decrypt after transport drop must return SessionFailed: {result:?}"
    );

    // Subsequent encrypt also returns SessionFailed.
    let frame3 = sess_b.mux().build_data_frame(s1, b"reply").unwrap();
    let result = sess_b.encrypt(&frame3);
    assert!(
        matches!(result, Err(SecureError::SessionFailed)),
        "encrypt after transport drop must return SessionFailed: {result:?}"
    );
}

/// A control message with truncated CBOR (simulating a split across two
/// frames) is rejected. Control messages must be complete in one frame.
#[test]
fn pairing_only_split_control_message() {
    use lptr_proto::{INNER_HEADER_LEN, MessageType, encode_inner_header};

    let mut mux = Mux::new(false, true);

    // Build a valid OPEN_STREAM CBOR body, then truncate it so the CBOR
    // is incomplete. This simulates a sender splitting a control message
    // across two frames.
    let valid_cbor = {
        let mut buf = Vec::new();
        ciborium::into_writer(
            &std::collections::BTreeMap::from([("purpose".to_string(), "pairing".to_string())]),
            &mut buf,
        )
        .unwrap();
        buf
    };

    // Truncate to half the body length (incomplete CBOR).
    let truncated = &valid_cbor[..valid_cbor.len() / 2];

    let header = encode_inner_header(MessageType::OpenStream, 1);
    let mut frame = Vec::with_capacity(INNER_HEADER_LEN + truncated.len());
    frame.extend_from_slice(&header);
    frame.extend_from_slice(truncated);

    let result = mux.process_frame(&frame);
    match &result {
        Err(SecureError::ProtocolViolation { detail }) => {
            assert!(
                detail.contains("CBOR decode"),
                "error must mention CBOR decode: {detail}"
            );
        }
        other => panic!("expected ProtocolViolation with CBOR decode detail, got {other:?}"),
    }
    // The mux must hold at most one stream buffer (none opened).
    assert_eq!(
        mux.data_stream_count(),
        0,
        "no stream must be opened from a split message"
    );
}

/// Nested CBOR maps through process_frame trigger the recursion limit.
///
/// Each level is a CBOR map(1) with text key "inner", which forces
/// the deserializer to descend into the value. Depth 17 exceeds the
/// recursion limit (16). The error detail must mention
/// "RecursionLimit".
///
/// Attacks 1-3 (second stream, PING, split CBOR) are covered by the
/// unit tests `second_stream_denied_on_pairing_only` and
/// `pairing_only_ping_violation`, and by the integration test
/// `pairing_only_split_control_message` above.
/// This test is the only integration-level check that exercises the
/// recursion limit through the real `process_frame` dispatch path.
#[test]
fn deep_cbor_maps_rejected_by_recursion_limit() {
    use lptr_proto::{INNER_HEADER_LEN, MessageType, encode_inner_header};

    let mut mux = Mux::new(false, true);

    let depth: usize = 17;
    let key_bytes: &[u8] = b"inner";
    let mut deep_cbor = Vec::new();
    for _ in 0..depth {
        deep_cbor.push(0xA1); // map(1)
        deep_cbor.push(0x65); // text(5)
        deep_cbor.extend_from_slice(key_bytes);
    }
    deep_cbor.push(0xF6); // null (innermost value)

    let header = encode_inner_header(MessageType::OpenStream, 1);
    let mut frame = Vec::with_capacity(INNER_HEADER_LEN + deep_cbor.len());
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&deep_cbor);

    let result = mux.process_frame(&frame);
    match &result {
        Err(SecureError::ProtocolViolation { detail }) => {
            assert!(
                detail.contains("RecursionLimit"),
                "error must mention the recursion limit: {detail}"
            );
        }
        other => {
            panic!("expected ProtocolViolation with RecursionLimit, got {other:?}")
        }
    }
}

/// Two streams driven from concurrent tasks in both directions.
///
/// Each producer runs as a tokio task feeding its own bounded channel.
/// The consumer processes frames from both channels via `select!`. The
/// test asserts:
///   1. Per-stream ordering on both receivers.
///   2. No starvation: if one stream drained completely before the
///      other started, the imbalance would equal the total count.
///      With bounded channels and round-robin select, the imbalance
///      stays below that limit.
#[tokio::test]
async fn interleaved_streams_keep_order() {
    let (mut sess_a, mut sess_b) = paired_sessions().await;

    // A opens stream 1 (odd ID, initiator).
    let s1 = sess_a.mux_mut().open_stream().unwrap();
    assert_eq!(s1, 1);

    // B opens stream 2 (even ID, responder).
    let s2 = sess_b.mux_mut().open_stream().unwrap();
    assert_eq!(s2, 2);

    // Exchange OPEN_STREAM messages both ways.
    let open_s1 = sess_a.mux().build_open_stream(s1, "stream-1").unwrap();
    let ct = sess_a.encrypt(&open_s1).unwrap();
    let pt = sess_b.decrypt(&ct).unwrap();
    sess_b.mux_mut().process_frame(&pt).unwrap();

    let open_s2 = sess_b.mux().build_open_stream(s2, "stream-2").unwrap();
    let ct = sess_b.encrypt(&open_s2).unwrap();
    let pt = sess_a.decrypt(&ct).unwrap();
    sess_a.mux_mut().process_frame(&pt).unwrap();

    // Pre-encrypt frames from both sides. The encryption is sequential
    // because Session requires &mut self. The concurrency is in the
    // delivery and processing.
    let count: usize = 50;

    let mut a_cts = Vec::with_capacity(count);
    let mut a_expected: Vec<Vec<u8>> = Vec::with_capacity(count);
    for i in 0..count {
        let data = format!("a{i}").into_bytes();
        let frame = sess_a.mux().build_data_frame(s1, &data).unwrap();
        let ct = sess_a.encrypt(&frame).unwrap();
        a_cts.push(ct);
        a_expected.push(data);
    }

    let mut b_cts = Vec::with_capacity(count);
    let mut b_expected: Vec<Vec<u8>> = Vec::with_capacity(count);
    for i in 0..count {
        let data = format!("b{i}").into_bytes();
        let frame = sess_b.mux().build_data_frame(s2, &data).unwrap();
        let ct = sess_b.encrypt(&frame).unwrap();
        b_cts.push(ct);
        b_expected.push(data);
    }

    // Bounded channels (capacity 1) force the producers to wait for the
    // consumer between sends. This creates interleaving without sleeps.
    let (tx_a, mut rx_a) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
    let (tx_b, mut rx_b) = tokio::sync::mpsc::channel::<Vec<u8>>(1);

    let prod_a = tokio::spawn(async move {
        for ct in a_cts {
            tx_a.send(ct).await.unwrap();
        }
    });

    let prod_b = tokio::spawn(async move {
        for ct in b_cts {
            tx_b.send(ct).await.unwrap();
        }
    });

    // Consumer: read from both channels concurrently, decrypt, process.
    let mut s1_received: Vec<Vec<u8>> = Vec::new();
    let mut s2_received: Vec<Vec<u8>> = Vec::new();
    let mut a_count: usize = 0;
    let mut b_count: usize = 0;
    let mut max_imbalance: usize = 0;

    loop {
        if a_count >= count && b_count >= count {
            break;
        }
        tokio::select! {
            Some(ct) = rx_a.recv(), if a_count < count => {
                let pt = sess_b.decrypt(&ct).unwrap();
                let event = sess_b.mux_mut().process_frame(&pt).unwrap().unwrap();
                match event {
                    MuxEvent::Data { stream_id, data } => {
                        assert_eq!(stream_id, s1);
                        s1_received.push(data);
                        a_count += 1;
                    }
                    other => panic!("expected Data, got {other:?}"),
                }
                max_imbalance = max_imbalance.max(a_count.abs_diff(b_count));
            }
            Some(ct) = rx_b.recv(), if b_count < count => {
                let pt = sess_a.decrypt(&ct).unwrap();
                let event = sess_a.mux_mut().process_frame(&pt).unwrap().unwrap();
                match event {
                    MuxEvent::Data { stream_id, data } => {
                        assert_eq!(stream_id, s2);
                        s2_received.push(data);
                        b_count += 1;
                    }
                    other => panic!("expected Data, got {other:?}"),
                }
                max_imbalance = max_imbalance.max(a_count.abs_diff(b_count));
            }
        }
    }

    prod_a.await.unwrap();
    prod_b.await.unwrap();

    // 1. Per-stream ordering.
    assert_eq!(
        s1_received, a_expected,
        "stream-1 data must arrive in send order"
    );
    assert_eq!(
        s2_received, b_expected,
        "stream-2 data must arrive in send order"
    );

    // 2. No starvation. If one stream drained completely before the
    //    other started, the imbalance would equal `count`. With bounded
    //    channels and round-robin select, the imbalance stays low.
    assert!(
        max_imbalance < count,
        "one stream must not drain completely before the other starts: \
         max_imbalance={max_imbalance}, count={count}"
    );
}

/// A MAX_FRAME_PAYLOAD-sized payload survives the full path:
/// build_data_frame -> encrypt -> decrypt -> process_frame.
#[tokio::test]
async fn max_frame_payload_end_to_end() {
    use lptr_proto::MAX_FRAME_PAYLOAD;

    let (mut sess_a, mut sess_b) = paired_sessions().await;

    // Open a stream.
    let s1 = sess_a.mux_mut().open_stream().unwrap();
    let open = sess_a.mux().build_open_stream(s1, "big").unwrap();
    let ct_open = sess_a.encrypt(&open).unwrap();
    let pt_open = sess_b.decrypt(&ct_open).unwrap();
    sess_b.mux_mut().process_frame(&pt_open).unwrap();

    // Build a payload that fills one frame exactly.
    let payload: Vec<u8> = (0..MAX_FRAME_PAYLOAD).map(|i| (i % 251) as u8).collect();
    assert_eq!(payload.len(), MAX_FRAME_PAYLOAD);

    let frame = sess_a.mux().build_data_frame(s1, &payload).unwrap();
    let ct = sess_a.encrypt(&frame).unwrap();
    let pt = sess_b.decrypt(&ct).unwrap();
    let event = sess_b
        .mux_mut()
        .process_frame(&pt)
        .unwrap()
        .expect("must produce a Data event");

    match event {
        MuxEvent::Data { stream_id, data } => {
            assert_eq!(stream_id, s1);
            assert_eq!(
                data, payload,
                "MAX_FRAME_PAYLOAD data must round-trip byte-identical"
            );
        }
        other => panic!("expected Data event, got {other:?}"),
    }
}
