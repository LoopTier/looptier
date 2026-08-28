//! Simulation tests for the handshake and session layers.
//!
//! These tests exercise timeout, drop mid-handshake, preamble tamper,
//! responder-side timeout, and the simultaneous-connect tie-break using
//! tokio duplex streams.

use lptr_identity::DeviceId;
use lptr_proto::{HANDSHAKE_IK, PREAMBLE_LEN, build_preamble};
use lptr_secure::handshake::{ik_initiate, ik_respond, read_preamble, xx_initiate, xx_respond};
use lptr_secure::session::{handle_inbound, tiebreak_keep_initiator};
use lptr_secure::{KnownKeys, SecureError, XxGate};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::Duration;
use x25519_dalek::{PublicKey, StaticSecret};

/// Generate a key pair and return (secret_bytes, public_bytes, DeviceId).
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

struct DenyAllGate;
impl XxGate for DenyAllGate {
    fn may_accept_xx(&self) -> bool {
        false
    }
}

struct AllowAllGate;
impl XxGate for AllowAllGate {
    fn may_accept_xx(&self) -> bool {
        true
    }
}

struct EmptyKnown;
impl KnownKeys for EmptyKnown {
    fn is_known(&self, _key: &[u8; 32]) -> bool {
        false
    }
}

/// Handshake timeout: the initiator times out when the responder does not
/// reply. Uses a paused clock so the test finishes instantly.
#[tokio::test(start_paused = true)]
async fn handshake_timeout() {
    let (secret_a, _pub_a, _id_a) = gen_keypair(50);
    let (_, _, id_b) = gen_keypair(51);

    let (mut client, _server) = duplex(8192);

    let result = xx_initiate(&mut client, &secret_a, &id_b).await;
    assert!(
        matches!(result, Err(SecureError::HandshakeTimeout { .. })),
        "expected timeout, got {result:?}"
    );
}

/// Responder-side handshake timeout: handle_inbound times out when the
/// initiator sends an IK preamble but then goes silent. Uses a paused clock.
/// An IK preamble is used because the XX gate denies immediately (no timeout).
#[tokio::test(start_paused = true)]
async fn responder_handshake_timeout() {
    let (secret_b, _pub_b, _id_b) = gen_keypair(52);

    let (mut client, mut server) = duplex(8192);

    // Send a valid IK preamble but no handshake messages. The responder
    // will wait for IK message 1 and time out.
    let preamble = build_preamble(lptr_proto::HANDSHAKE_IK);
    client.write_all(&preamble).await.unwrap();

    let result = handle_inbound(&mut server, &secret_b, &DenyAllGate, &EmptyKnown).await;

    assert!(
        matches!(result, Err(SecureError::HandshakeTimeout { .. })),
        "responder must time out: {result:?}"
    );
}

/// Preamble tamper: flipping the handshake-kind byte causes the handshake
/// to fail with a preamble parse error.
#[tokio::test]
async fn preamble_tamper_fails() {
    let (secret_b, _pub_b, _id_b) = gen_keypair(53);

    let (mut client, mut server) = duplex(8192);

    // Build a valid preamble, then flip the kind byte to an invalid value.
    let mut preamble = build_preamble(lptr_proto::HANDSHAKE_XX);
    preamble[5] = 0xFF; // invalid handshake kind
    client.write_all(&preamble).await.unwrap();

    let result = handle_inbound(&mut server, &secret_b, &DenyAllGate, &EmptyKnown).await;

    assert!(
        matches!(result, Err(SecureError::Proto(..))),
        "tampered preamble must fail with Proto error: {result:?}"
    );
}

/// Drop mid-handshake: the initiator gets an I/O error when the responder
/// drops the connection after reading the preamble.
#[tokio::test]
async fn drop_mid_handshake() {
    let (secret_a, _pub_a, _id_a) = gen_keypair(60);
    let (_, _, id_b) = gen_keypair(61);

    let (mut client, server) = duplex(8192);

    let initiator = tokio::spawn(async move { xx_initiate(&mut client, &secret_a, &id_b).await });

    // The responder reads the preamble then drops the connection.
    let mut server_stream = server;
    let _ = read_preamble(&mut server_stream).await;
    drop(server_stream);

    let result = initiator.await.unwrap();
    assert!(result.is_err(), "initiator must fail when responder drops");
}

/// Simultaneous-connect tie-break: both ends agree on which session to keep.
#[tokio::test]
async fn simultaneous_connect_tiebreak() {
    let (secret_a, pub_a, id_a) = gen_keypair(64);
    let (secret_b, pub_b, id_b) = gen_keypair(72);

    let known_a = TestKnownKeys { keys: vec![pub_b] };
    let known_b = TestKnownKeys { keys: vec![pub_a] };

    // A initiates to B.
    let (mut c_ab, mut s_ab) = duplex(8192);
    // B initiates to A.
    let (mut c_ba, mut s_ba) = duplex(8192);

    let a_init = tokio::spawn({
        let secret = secret_a;
        let target = id_b.clone();
        let pub_b_copy = pub_b;
        async move { ik_initiate(&mut c_ab, &secret, &pub_b_copy, &target).await }
    });

    let b_resp = tokio::spawn({
        let secret = secret_b;
        async move {
            let (kind, preamble) = read_preamble(&mut s_ab).await.unwrap();
            assert_eq!(kind, HANDSHAKE_IK);
            ik_respond(&mut s_ab, &secret, &preamble, &known_b).await
        }
    });

    let b_init = tokio::spawn({
        let secret = secret_b;
        let target = id_a.clone();
        let pub_a_copy = pub_a;
        async move { ik_initiate(&mut c_ba, &secret, &pub_a_copy, &target).await }
    });

    let a_resp = tokio::spawn({
        let secret = secret_a;
        async move {
            let (kind, preamble) = read_preamble(&mut s_ba).await.unwrap();
            assert_eq!(kind, HANDSHAKE_IK);
            ik_respond(&mut s_ba, &secret, &preamble, &known_a).await
        }
    });

    // Both handshakes should succeed.
    let _ = a_init.await.unwrap().expect("A->B initiator must succeed");
    let _ = b_resp.await.unwrap().expect("B responder must succeed");
    let _ = b_init.await.unwrap().expect("B->A initiator must succeed");
    let _ = a_resp.await.unwrap().expect("A responder must succeed");

    // The tie-break rule is deterministic: both ends agree.
    assert_ne!(
        id_a.as_bytes(),
        id_b.as_bytes(),
        "Device IDs must differ for distinct keys"
    );
    let a_keeps = tiebreak_keep_initiator(&id_a, &id_b);
    let b_keeps = tiebreak_keep_initiator(&id_b, &id_a);
    // Exactly one of the two initiated sessions survives.
    assert!(
        a_keeps ^ b_keeps,
        "exactly one end must keep its initiator session: \
         a_keeps={a_keeps} b_keeps={b_keeps} id_a={id_a:?} id_b={id_b:?}"
    );
}

/// Oversize control-message frame is rejected by the size check, not by
/// CBOR decode. The payload is a valid CBOR body padded past the limit.
#[tokio::test]
async fn oversize_control_message() {
    use lptr_proto::{INNER_HEADER_LEN, MAX_FRAME_PAYLOAD, MessageType, encode_inner_header};
    use lptr_secure::mux::Mux;

    let mut mux = Mux::new(false, false);

    // Build a valid CBOR body for OpenStreamMsg, then pad it past the
    // payload limit. The size check must fire before CBOR decode.
    let valid_cbor = {
        let mut buf = Vec::new();
        ciborium::into_writer(
            &std::collections::BTreeMap::from([("purpose".to_string(), "test".to_string())]),
            &mut buf,
        )
        .unwrap();
        buf
    };
    let pad_len = MAX_FRAME_PAYLOAD + 1 - valid_cbor.len();
    let mut payload = valid_cbor;
    payload.extend(vec![0u8; pad_len]);

    let header = encode_inner_header(MessageType::OpenStream, 1);
    let mut frame = Vec::with_capacity(INNER_HEADER_LEN + payload.len());
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&payload);

    let result = mux.process_frame(&frame);
    match &result {
        Err(SecureError::ProtocolViolation { detail }) => {
            assert!(
                detail.contains("exceeds one frame"),
                "must be the size check, not CBOR decode: {detail}"
            );
        }
        other => panic!("expected ProtocolViolation with size detail, got {other:?}"),
    }
}

/// Session Debug and HandshakeOutcome Debug do not leak key bytes.
/// Checks hex, decimal (Rust default for `[u8; 32]` Debug), and raw byte
/// patterns.
#[tokio::test]
async fn debug_redaction_does_not_leak_keys() {
    let (secret_a, pub_a, id_a) = gen_keypair(90);
    let (secret_b, pub_b, id_b) = gen_keypair(91);

    let known_b = TestKnownKeys { keys: vec![pub_a] };

    let (mut client, mut server) = duplex(65536);

    let init = tokio::spawn(async move {
        let transport = ik_initiate(&mut client, &secret_a, &pub_b, &id_b)
            .await
            .expect("IK initiator must succeed");
        lptr_secure::session::Session::new(id_b, transport, true)
    });

    let resp = tokio::spawn(async move {
        let (_, preamble) = read_preamble(&mut server).await.unwrap();
        let transport = ik_respond(&mut server, &secret_b, &preamble, &known_b)
            .await
            .expect("IK responder must succeed");
        lptr_secure::session::Session::new(id_a, transport, false)
    });

    let session_a = init.await.unwrap();
    let _session_b = resp.await.unwrap();

    let debug_str = format!("{session_a:?}");

    // The secret key bytes must not appear in hex encoding.
    let secret_hex: String = secret_a.iter().map(|b| format!("{b:02x}")).collect();
    assert!(
        !debug_str.contains(&secret_hex),
        "Debug output must not contain the secret key in hex"
    );

    // The secret key bytes must not appear in Rust's decimal Debug format
    // (the default for [u8; 32] is comma-separated decimal values).
    let secret_debug = format!("{secret_a:?}");
    assert!(
        !debug_str.contains(&secret_debug),
        "Debug output must not contain the secret key in decimal debug"
    );

    // The public key bytes must not appear in hex.
    let pub_hex: String = pub_a.iter().map(|b| format!("{b:02x}")).collect();
    assert!(
        !debug_str.contains(&pub_hex),
        "Debug output must not contain the public key in hex"
    );

    // The public key bytes must not appear in decimal Debug format.
    let pub_debug = format!("{pub_a:?}");
    assert!(
        !debug_str.contains(&pub_debug),
        "Debug output must not contain the public key in decimal debug"
    );
}

/// Changing one valid preamble into another valid preamble (XX to IK)
/// makes the Noise prologue binding reject the handshake. This is the
/// downgrade-protection property. The initiator must fail with
/// `HandshakeFailed` when processing message 2 because the AEAD
/// authentication fails on the mismatched prologue hash.
#[tokio::test(start_paused = true)]
async fn preamble_kind_swap_rejected_by_prologue() {
    let (secret_a, _pub_a, _id_a) = gen_keypair(43);
    let (secret_b, _pub_b, id_b) = gen_keypair(44);

    // --- Control path: an untampered XX handshake succeeds. ---
    {
        let (mut c, mut s) = duplex(8192);
        let init_ok = tokio::spawn({
            let secret = secret_a;
            let target = id_b.clone();
            async move { xx_initiate(&mut c, &secret, &target).await }
        });
        let resp_ok = tokio::spawn({
            let secret = secret_b;
            async move {
                let (_, p) = read_preamble(&mut s).await.unwrap();
                xx_respond(&mut s, &secret, &p, &AllowAllGate).await
            }
        });
        init_ok
            .await
            .unwrap()
            .expect("control: untampered XX must succeed (initiator)");
        resp_ok
            .await
            .unwrap()
            .expect("control: untampered XX must succeed (responder)");
    }

    // --- Attack path: man-in-the-middle swaps the preamble kind byte. ---
    let (mut client, mut mitm_client) = duplex(8192);
    let (mut mitm_server, mut server) = duplex(8192);

    let initiator = tokio::spawn(async move { xx_initiate(&mut client, &secret_a, &id_b).await });

    // The responder calls xx_respond and uses the received (tampered)
    // preamble bytes as the Noise prologue.
    let responder = tokio::spawn(async move {
        let (_, preamble_buf) = read_preamble(&mut server).await.unwrap();
        xx_respond(&mut server, &secret_b, &preamble_buf, &AllowAllGate).await
    });

    // Man-in-the-middle: read the preamble from the initiator.
    let mut preamble = [0u8; PREAMBLE_LEN];
    mitm_client.read_exact(&mut preamble).await.unwrap();

    assert_eq!(
        preamble[5],
        lptr_proto::HANDSHAKE_XX,
        "initiator must send XX preamble"
    );

    // Swap the kind byte from XX (1) to IK (2). Both are valid, but the
    // responder's prologue hash will differ from the initiator's.
    preamble[5] = lptr_proto::HANDSHAKE_IK;
    mitm_server.write_all(&preamble).await.unwrap();

    // Relay message 1 (initiator -> responder). Message 1 in XX is the
    // ephemeral key — no AEAD, so the relay succeeds despite the
    // prologue mismatch.
    let mut len_buf = [0u8; 2];
    mitm_client.read_exact(&mut len_buf).await.unwrap();
    let msg1_len = u16::from_be_bytes(len_buf) as usize;
    let mut msg1 = vec![0u8; msg1_len];
    mitm_client.read_exact(&mut msg1).await.unwrap();
    mitm_server.write_all(&len_buf).await.unwrap();
    mitm_server.write_all(&msg1).await.unwrap();

    // Relay message 2 (responder -> initiator). The responder encrypts
    // its static key under a handshake hash derived from the tampered
    // preamble. The initiator will fail to decrypt because its hash
    // used the original preamble.
    let mut len_buf2 = [0u8; 2];
    mitm_server.read_exact(&mut len_buf2).await.unwrap();
    let msg2_len = u16::from_be_bytes(len_buf2) as usize;
    let mut msg2 = vec![0u8; msg2_len];
    mitm_server.read_exact(&mut msg2).await.unwrap();
    mitm_client.write_all(&len_buf2).await.unwrap();
    mitm_client.write_all(&msg2).await.unwrap();

    // The initiator must fail with HandshakeFailed at message 2
    // decryption — not a timeout.
    let init_result = initiator.await.unwrap();
    assert!(
        matches!(init_result, Err(SecureError::HandshakeFailed { .. })),
        "initiator must fail with HandshakeFailed on prologue mismatch: {init_result:?}"
    );

    // Drop the man-in-the-middle streams so the responder gets EOF instead of
    // waiting for message 3 forever.
    drop(mitm_client);
    drop(mitm_server);

    // The responder fails because message 3 never arrives (the
    // initiator dropped after the HandshakeFailed error).
    let resp_result = responder.await.unwrap();
    assert!(
        resp_result.is_err(),
        "responder must fail when the initiator drops: {resp_result:?}"
    );
}

/// A tampered handshake message fails the initiator. A man-in-the-middle
/// flips a byte in message 1. The responder processes a corrupted
/// ephemeral key and produces message 2 under the wrong DH context.
/// The initiator fails to decrypt message 2 with `HandshakeFailed`.
/// The responder simply never receives message 3.
#[tokio::test(start_paused = true)]
async fn tampered_handshake_message_fails_the_initiator() {
    let (secret_a, _pub_a, _id_a) = gen_keypair(45);
    let (secret_b, _pub_b, id_b) = gen_keypair(46);

    // Man-in-the-middle setup.
    let (mut client, mut mitm_client) = duplex(8192);
    let (mut mitm_server, mut server) = duplex(8192);

    let initiator = tokio::spawn(async move { xx_initiate(&mut client, &secret_a, &id_b).await });

    let responder = tokio::spawn(async move {
        let (_, preamble_buf) = read_preamble(&mut server).await.unwrap();
        xx_respond(&mut server, &secret_b, &preamble_buf, &AllowAllGate).await
    });

    // Forward the preamble unmodified.
    let mut preamble = [0u8; PREAMBLE_LEN];
    mitm_client.read_exact(&mut preamble).await.unwrap();
    mitm_server.write_all(&preamble).await.unwrap();

    // Tamper message 1 (initiator -> responder): flip a byte in the
    // ephemeral key. Message 1 in XX has no AEAD, so the responder
    // accepts the corrupted ephemeral key without error.
    let mut len_buf = [0u8; 2];
    mitm_client.read_exact(&mut len_buf).await.unwrap();
    let msg1_len = u16::from_be_bytes(len_buf) as usize;
    let mut msg1 = vec![0u8; msg1_len];
    mitm_client.read_exact(&mut msg1).await.unwrap();
    if !msg1.is_empty() {
        msg1[0] ^= 0xFF;
    }
    mitm_server.write_all(&len_buf).await.unwrap();
    mitm_server.write_all(&msg1).await.unwrap();

    // Relay message 2 (responder -> initiator). The responder produced
    // this under the wrong DH context (corrupted ephemeral key). The
    // initiator must fail to decrypt it.
    let mut len_buf2 = [0u8; 2];
    mitm_server.read_exact(&mut len_buf2).await.unwrap();
    let msg2_len = u16::from_be_bytes(len_buf2) as usize;
    let mut msg2 = vec![0u8; msg2_len];
    mitm_server.read_exact(&mut msg2).await.unwrap();
    mitm_client.write_all(&len_buf2).await.unwrap();
    mitm_client.write_all(&msg2).await.unwrap();

    // The initiator must fail with HandshakeFailed at message 2
    // (AEAD decrypt error from the wrong DH context), not a timeout.
    let init_result = initiator.await.unwrap();
    assert!(
        matches!(init_result, Err(SecureError::HandshakeFailed { .. })),
        "initiator must fail with HandshakeFailed on tampered message: {init_result:?}"
    );

    // Drop the man-in-the-middle streams so the responder gets EOF.
    drop(mitm_client);
    drop(mitm_server);

    // The responder never receives message 3 because the initiator
    // dropped after the HandshakeFailed error.
    let resp_result = responder.await.unwrap();
    assert!(
        resp_result.is_err(),
        "responder must fail when message 3 never arrives: {resp_result:?}"
    );
}

/// Recording a handshake message from one connection and replaying it into
/// a new connection fails the handshake. No session results from the replay.
#[tokio::test(start_paused = true)]
async fn replayed_handshake_message_rejected() {
    let (secret_a, _pub_a, _id_a) = gen_keypair(55);
    let (secret_b, _pub_b, id_b) = gen_keypair(56);

    // Run a real XX handshake through a man-in-the-middle to record message 1.
    let (mut client1, mut mitm_client1) = duplex(8192);
    let (mut mitm_server1, mut server1) = duplex(8192);

    let initiator1 = tokio::spawn(async move { xx_initiate(&mut client1, &secret_a, &id_b).await });

    let secret_b_1 = secret_b;
    let responder1 = tokio::spawn(async move {
        let (_, preamble_buf) = read_preamble(&mut server1).await.unwrap();
        xx_respond(&mut server1, &secret_b_1, &preamble_buf, &AllowAllGate).await
    });

    // Record the preamble and message 1 from the first connection.
    let mut preamble1 = [0u8; PREAMBLE_LEN];
    mitm_client1.read_exact(&mut preamble1).await.unwrap();
    mitm_server1.write_all(&preamble1).await.unwrap();

    let mut len_buf1 = [0u8; 2];
    mitm_client1.read_exact(&mut len_buf1).await.unwrap();
    let msg1_len = u16::from_be_bytes(len_buf1) as usize;
    let mut recorded_msg1 = vec![0u8; msg1_len];
    mitm_client1.read_exact(&mut recorded_msg1).await.unwrap();
    mitm_server1.write_all(&len_buf1).await.unwrap();
    mitm_server1.write_all(&recorded_msg1).await.unwrap();

    // Forward message 2 (responder -> initiator).
    let mut len_buf2 = [0u8; 2];
    mitm_server1.read_exact(&mut len_buf2).await.unwrap();
    let msg2_len = u16::from_be_bytes(len_buf2) as usize;
    let mut msg2 = vec![0u8; msg2_len];
    mitm_server1.read_exact(&mut msg2).await.unwrap();
    mitm_client1.write_all(&len_buf2).await.unwrap();
    mitm_client1.write_all(&msg2).await.unwrap();

    // Forward message 3 (initiator -> responder).
    let mut len_buf3 = [0u8; 2];
    mitm_client1.read_exact(&mut len_buf3).await.unwrap();
    let msg3_len = u16::from_be_bytes(len_buf3) as usize;
    let mut msg3 = vec![0u8; msg3_len];
    mitm_client1.read_exact(&mut msg3).await.unwrap();
    mitm_server1.write_all(&len_buf3).await.unwrap();
    mitm_server1.write_all(&msg3).await.unwrap();

    // The first handshake must succeed (verifies the recorded message is valid).
    let _ = initiator1
        .await
        .unwrap()
        .expect("first handshake must succeed");
    let _ = responder1
        .await
        .unwrap()
        .expect("first handshake must succeed");

    // Now open a NEW connection and replay the recorded message 1 into it.
    let (mut replay_client, mut replay_server) = duplex(8192);

    // Send the same preamble.
    replay_client.write_all(&preamble1).await.unwrap();
    // Send the recorded message 1.
    replay_client.write_all(&len_buf1).await.unwrap();
    replay_client.write_all(&recorded_msg1).await.unwrap();

    // The new responder processes the replayed message.
    let secret_b_2 = secret_b;
    let replay_responder = tokio::spawn(async move {
        let (_, preamble_buf) = read_preamble(&mut replay_server).await.unwrap();
        xx_respond(
            &mut replay_server,
            &secret_b_2,
            &preamble_buf,
            &AllowAllGate,
        )
        .await
    });

    // The responder will process message 1 (it has fresh ephemeral state, so
    // it may accept message 1). It sends message 2, which will be different
    // from the original. If the attacker then replays the original message 3,
    // the responder must reject it because the message 3 carries the
    // initiator's static key encrypted under a different ephemeral key pair.

    // Try to read message 2 from the responder.
    let mut len_buf_r2 = [0u8; 2];
    let read_result = tokio::time::timeout(
        Duration::from_secs(5),
        replay_client.read_exact(&mut len_buf_r2),
    )
    .await;

    match read_result {
        Ok(Ok(_)) => {
            // Responder sent message 2. Now replay the original message 3.
            let r2_len = u16::from_be_bytes(len_buf_r2) as usize;
            let mut r2_body = vec![0u8; r2_len];
            let _ = replay_client.read_exact(&mut r2_body).await;

            // Replay the original message 3 (encrypted under the first
            // connection's ephemeral keys — will not decrypt here).
            replay_client.write_all(&len_buf3).await.unwrap();
            replay_client.write_all(&msg3).await.unwrap();

            // The responder must fail with HandshakeFailed: the replayed
            // message 3 was encrypted under the first session's ephemeral
            // keys and does not decrypt in this new handshake context.
            let resp_result = replay_responder.await.unwrap();
            assert!(
                matches!(resp_result, Err(SecureError::HandshakeFailed { .. })),
                "replayed message 3 must fail with HandshakeFailed: {resp_result:?}"
            );
        }
        Ok(Err(_)) => {
            // Responder closed the connection: replay rejected early.
            let resp_result = replay_responder.await.unwrap();
            assert!(
                resp_result.is_err(),
                "responder must fail on replay: {resp_result:?}"
            );
        }
        Err(_) => {
            panic!("the replay test must complete within the timeout");
        }
    }
}

/// Two paired instances connect to each other simultaneously. After the
/// tie-break, exactly one session remains in the session table. The
/// duplicate is returned for cleanup.
#[tokio::test]
async fn simultaneous_connect_keeps_one_session() {
    use lptr_secure::session::SessionTable;

    let (secret_a, pub_a, id_a) = gen_keypair(64);
    let (secret_b, pub_b, id_b) = gen_keypair(72);

    let known_a = TestKnownKeys { keys: vec![pub_b] };
    let known_b = TestKnownKeys { keys: vec![pub_a] };

    // A initiates to B.
    let (mut c_ab, mut s_ab) = duplex(8192);
    // B initiates to A.
    let (mut c_ba, mut s_ba) = duplex(8192);

    let a_init = tokio::spawn({
        let secret = secret_a;
        let target = id_b.clone();
        let pub_b_copy = pub_b;
        async move { ik_initiate(&mut c_ab, &secret, &pub_b_copy, &target).await }
    });

    let b_resp = tokio::spawn({
        let secret = secret_b;
        async move {
            let (kind, preamble) = read_preamble(&mut s_ab).await.unwrap();
            assert_eq!(kind, HANDSHAKE_IK);
            ik_respond(&mut s_ab, &secret, &preamble, &known_b).await
        }
    });

    let b_init = tokio::spawn({
        let secret = secret_b;
        let target = id_a.clone();
        let pub_a_copy = pub_a;
        async move { ik_initiate(&mut c_ba, &secret, &pub_a_copy, &target).await }
    });

    let a_resp = tokio::spawn({
        let secret = secret_a;
        async move {
            let (kind, preamble) = read_preamble(&mut s_ba).await.unwrap();
            assert_eq!(kind, HANDSHAKE_IK);
            ik_respond(&mut s_ba, &secret, &preamble, &known_a).await
        }
    });

    // Both handshakes succeed.
    let transport_a_init = a_init.await.unwrap().expect("A->B must succeed");
    let transport_b_resp = b_resp.await.unwrap().expect("B resp must succeed");
    let transport_b_init = b_init.await.unwrap().expect("B->A must succeed");
    let transport_a_resp = a_resp.await.unwrap().expect("A resp must succeed");

    // Build sessions from both handshakes at A's side.
    let session_a_initiated =
        lptr_secure::session::Session::new(id_b.clone(), transport_a_init, true);
    let session_a_received =
        lptr_secure::session::Session::new(id_b.clone(), transport_a_resp, false);

    // Insert both into A's session table.
    let mut table_a = SessionTable::new(id_a.clone());
    let dropped_1 = table_a.insert(session_a_initiated);
    assert!(
        dropped_1.is_none(),
        "first insert must succeed with no conflict"
    );

    let dropped_2 = table_a.insert(session_a_received);
    assert!(
        dropped_2.is_some(),
        "second insert must return the dropped session"
    );

    // Exactly one session remains.
    assert_eq!(table_a.len(), 1, "exactly one session must remain");

    // The surviving session is the one whose initiator has the smaller ID.
    // Derive the expected result from the raw byte comparison, not from
    // the tiebreak_keep_initiator helper (which is what the implementation
    // calls). If the implementation inverts the rule, this assertion fails.
    let surviving = table_a.get(&id_b).unwrap();
    let a_has_smaller_id = id_a.as_bytes() < id_b.as_bytes();
    assert_eq!(
        surviving.is_initiator(),
        a_has_smaller_id,
        "A keeps its initiated session only when A has the smaller ID"
    );

    // Repeat from B's perspective.
    let session_b_initiated =
        lptr_secure::session::Session::new(id_a.clone(), transport_b_init, true);
    let session_b_received =
        lptr_secure::session::Session::new(id_a.clone(), transport_b_resp, false);

    let mut table_b = SessionTable::new(id_b.clone());
    let _ = table_b.insert(session_b_initiated);
    let dropped_b = table_b.insert(session_b_received);
    assert!(dropped_b.is_some(), "B must also drop one session");
    assert_eq!(table_b.len(), 1, "B must also have exactly one session");

    // Both ends keep the session whose initiator has the smaller ID.
    let surviving_b = table_b.get(&id_a).unwrap();
    let b_has_smaller_id = id_b.as_bytes() < id_a.as_bytes();
    assert_eq!(
        surviving_b.is_initiator(),
        b_has_smaller_id,
        "B keeps its initiated session only when B has the smaller ID"
    );

    // The two surviving sessions must agree: one end is the initiator
    // and the other is the responder.
    assert_ne!(
        surviving.is_initiator(),
        surviving_b.is_initiator(),
        "the two surviving sessions must be complementary (one initiator, one responder)"
    );
}

/// The XX initiator withholds message 3 when the peer binding check
/// fails after message 2. A man-in-the-middle that intercepts the
/// connection must not see a third message.
#[tokio::test(start_paused = true)]
async fn xx_binding_mismatch_withholds_message_3() {
    let (secret_a, _pub_a, _id_a) = gen_keypair(40);
    let (secret_b, _pub_b, _id_b) = gen_keypair(41);
    // The initiator targets the wrong Device ID.
    let (_, _, wrong_target) = gen_keypair(99);

    // Man-in-the-middle setup: initiator <-> proxy <-> responder.
    let (mut client, mut mitm_client) = duplex(8192);
    let (mut mitm_server, mut server) = duplex(8192);

    let initiator =
        tokio::spawn(async move { xx_initiate(&mut client, &secret_a, &wrong_target).await });

    let responder = tokio::spawn(async move {
        let (_, preamble_buf) = read_preamble(&mut server).await.unwrap();
        xx_respond(&mut server, &secret_b, &preamble_buf, &AllowAllGate).await
    });

    // Forward the preamble.
    let mut preamble = [0u8; PREAMBLE_LEN];
    mitm_client.read_exact(&mut preamble).await.unwrap();
    mitm_server.write_all(&preamble).await.unwrap();

    // Forward message 1 (initiator -> responder).
    let mut len_buf = [0u8; 2];
    mitm_client.read_exact(&mut len_buf).await.unwrap();
    let msg1_len = u16::from_be_bytes(len_buf) as usize;
    let mut msg1 = vec![0u8; msg1_len];
    mitm_client.read_exact(&mut msg1).await.unwrap();
    mitm_server.write_all(&len_buf).await.unwrap();
    mitm_server.write_all(&msg1).await.unwrap();

    // Forward message 2 (responder -> initiator), unmodified.
    let mut len_buf2 = [0u8; 2];
    mitm_server.read_exact(&mut len_buf2).await.unwrap();
    let msg2_len = u16::from_be_bytes(len_buf2) as usize;
    let mut msg2 = vec![0u8; msg2_len];
    mitm_server.read_exact(&mut msg2).await.unwrap();
    mitm_client.write_all(&len_buf2).await.unwrap();
    mitm_client.write_all(&msg2).await.unwrap();

    // After message 2, the initiator detects the binding mismatch and
    // must NOT send message 3. Try to read from the initiator side.
    let mut len_buf3 = [0u8; 2];
    let read_result = tokio::time::timeout(
        Duration::from_secs(5),
        mitm_client.read_exact(&mut len_buf3),
    )
    .await;

    // The read must fail (EOF or timeout). Any success means message 3
    // was sent, which leaks the initiator's static key.
    match read_result {
        Ok(Ok(_)) => panic!("message 3 must not be sent when the binding check fails"),
        Ok(Err(_)) => {} // EOF: initiator dropped without sending.
        Err(_) => {}     // Timeout: initiator did not send.
    }

    // The initiator must have failed with PeerBindingMismatch.
    let init_result = initiator.await.unwrap();
    assert!(
        matches!(init_result, Err(SecureError::PeerBindingMismatch)),
        "initiator must reject on binding mismatch: {init_result:?}"
    );

    let _ = responder.await;
}
